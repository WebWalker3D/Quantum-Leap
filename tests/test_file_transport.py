# SPDX-License-Identifier: CPAL-1.0
#
# The contents of this file are subject to the Common Public Attribution License Version 1.0
# (the “License”); you may not use this file except in compliance with the License. You may
# obtain a copy of the License at https://opensource.org/license/CPAL-1.0. The License is
# based on the Mozilla Public License Version 1.1 but Sections 14 and 15 have been added to
# cover use of software over a computer network and provide for limited attribution for the
# Original Developer. In addition, Exhibit A has been modified to be consistent with Exhibit
# B.
# Software distributed under the License is distributed on an “AS IS” basis, WITHOUT WARRANTY
# OF ANY KIND, either express or implied. See the License for the specific language governing
# rights and limitations under the License.
# The Original Code is Quantum Leap.
# The Original Developer is the Initial Developer.
# The Initial Developer of the Original Code is Blaine Bouvier. All portions of the code
# written by Blaine Bouvier are Copyright (c) 2026 Blaine Bouvier. All Rights Reserved.
# Contributor: none designated in this notice.

"""File transport boundaries, slow durable replies, and listener ownership."""
import copy
import hashlib
import pickle
import socket
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock, patch
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from quantum_leap import crypto, transport as t, wire as w


class FileTransportTests(unittest.TestCase):
    def records(self):
        sid = bytes(range(16))
        client = crypto._Records(sid, bytes(48), bytes([1])*48)
        server = crypto._Records(sid, bytes([1])*48, bytes(48))
        server.seal(t.ESTABLISHED)
        return sid, client, server

    def slow_receipt(self, end=600., at=200.):
        sid, client, server = self.records()
        payload, mid, response = b'request', bytes([2])*16, b'durable response'
        digest = hashlib.sha256(payload).digest()
        raw = server.seal(t.FILE_RECEIPT + mid + len(payload).to_bytes(4,'big') + digest
                          + len(response).to_bytes(2,'big') + response)
        now, writes = [0.], []
        sock = Mock()
        def send(data, _):
            writes.append((data, now[0]))
            return len(data)
        sock.sendto.side_effect = send
        addr = ('127.0.0.1',1234)
        def read(_sock, until, **options):
            if options.get('poll'):
                raise TimeoutError
            if until < at:
                now[0] = until
                raise TimeoutError
            now[0] = at
            return addr, w.RECORD, sid, raw[w.HEADER.size:], raw
        with patch.object(t.time,'monotonic',side_effect=lambda:now[0]), patch.object(t,'read_packet',side_effect=read):
            if end <= at:
                with self.assertRaises(TimeoutError):
                    t._send_message(sock,addr,sid,client,payload,mid,digest,end,lambda:None,file_response=True)
            else:
                self.assertEqual(t._send_message(sock,addr,sid,client,payload,mid,digest,end,lambda:None,file_response=True),response)
        self.assertEqual(len(writes),6)
        self.assertTrue(all(raw == writes[0][0] for raw,_ in writes))
        self.assertEqual([stamp for _,stamp in writes],[0.,1.,3.,7.,11.,15.])

    def test_slow_receipt_waits_without_extra_data_writes(self):
        self.slow_receipt()

    def test_receipt_hard_deadline_is_not_extended(self):
        self.slow_receipt(end=199.)

    def test_lost_first_late_receipt_can_arrive_on_next_opportunity(self):
        self.slow_receipt(at=201.)

    def test_cached_receipt_retries_are_proactive_exact_and_bounded(self):
        sid,client,server=self.records()
        raw=server.seal(b'reply')
        now=[200.]
        sock=Mock()
        sock.sendto.side_effect=lambda raw,addr:len(raw)
        with patch.object(t.time,'monotonic',side_effect=lambda:now[0]):
            retired=t._FileRetired(('127.0.0.1',1234),sid,server,t._Images(),raw,b'close',1,800.)
            for at in (200.,201.,203.,207.,211.,215.,219.):
                now[0]=at
                retired.send(sock,800.)
        self.assertEqual(sock.sendto.call_count,6)
        self.assertTrue(all(call.args[0]==raw for call in sock.sendto.call_args_list))

    def test_file_extent_rejected_before_payload_allocation(self):
        message=t.Message(maximum=t.MAX_FILE_REQUEST)
        plain=t.DATA+t.DATA_FIELDS.pack(bytes(16),0,t.MAX_FILE_REQUEST+1)+bytes(t.CHUNK)
        with self.assertRaises(ValueError): message.append(plain,0)
        self.assertEqual(message.payload,b'')
        self.assertIsNone(message.mid)

    def test_listener_and_sender_reject_copy_and_foreign_thread(self):
        a,b=MLDSA65PrivateKey.generate(),MLDSA65PrivateKey.generate()
        with t.udp() as sock:
            sock.bind(('127.0.0.1',0))
            for owner in (t.FileReceiver(sock,a,b.public_key()), t.FileSender(sock,a,b.public_key())):
                for operation in (copy.copy,copy.deepcopy,pickle.dumps):
                    with self.assertRaises(TypeError): operation(owner)
                with ThreadPoolExecutor(max_workers=1) as pool:
                    with self.assertRaisesRegex(RuntimeError,'different process or thread'):
                        pool.submit(owner.__enter__).result()
            with t.FileReceiver(sock,a,b.public_key()) as owner:
                owner._operation_lock.acquire()
                try:
                    with self.assertRaises(RuntimeError): owner.receive_request(lambda _:None,.01)
                finally: owner._operation_lock.release()

    def test_two_requests_share_listener_and_whole_sender_lease(self):
        a,b=MLDSA65PrivateKey.generate(),MLDSA65PrivateKey.generate()
        accepted=[]
        with t.udp() as server, t.udp() as client:
            server.bind(('127.0.0.1',0))
            end=time.monotonic()+10
            def receive():
                with t.FileReceiver(server,b,a.public_key()) as receiver:
                    for _ in range(2):
                        def prepare(value):
                            return t.PreparedReply(value.upper(),lambda:accepted.append(value))
                        self.assertIsNotNone(receiver.receive_request(prepare,10,end=end))
                    receiver.receive_request(lambda _:self.fail('unexpected new request'),1,end=end,stop_on_close=True)
            with ThreadPoolExecutor(max_workers=1) as pool:
                received=pool.submit(receive)
                with t.FileSender(client,a,b.public_key()) as sender:
                    with self.assertRaisesRegex(t.SendError,'already in use'):
                        t.send(client,server.getsockname(),a,b.public_key(),b'',.01)
                    for value in (b'one',b'two'):
                        self.assertEqual(sender.send_request(server.getsockname(),value,end=end),value.upper())
                received.result(timeout=12)
        self.assertEqual(accepted,[b'one',b'two'])

    def test_invalid_prepared_response_never_runs_durable_commit(self):
        a,b=MLDSA65PrivateKey.generate(),MLDSA65PrivateKey.generate()
        sid,client,server=self.records()
        value=b'request'; raw=client.seal(t.DATA+t.DATA_FIELDS.pack(bytes(16),0,len(value))+value)
        message=t.Message(maximum=t.MAX_FILE_REQUEST)
        message.append(server.open(raw),0)
        committed=Mock()
        with t.udp() as sock:
            sock.bind(('127.0.0.1',0))
            with t.FileReceiver(sock,b,a.public_key()) as receiver:
                receiver.table=Mock()
                receiver.table.expire.side_effect=lambda now,end:end
                receiver.table.packet.return_value=(('127.0.0.1',1234),sid,server,raw,message,True)
                with patch.object(t,'read_packet',return_value=(None,)*5), self.assertRaisesRegex(TypeError,'bounded PreparedReply'):
                    receiver.receive_request(lambda _:t.PreparedReply(bytes(257),committed),1)
        committed.assert_not_called()

    def test_reordered_hole_ack_before_time_guard_avoids_congestion_cut(self):
        with patch.object(t.time,'monotonic',return_value=10.):
            state=t._Window(20)
        def sent(i,at):
            state.pending[i]=t._Chunk(bytes(472)); state.sent+=1; state.dispatch((i,),at)
        sent(0,10.)
        state.acknowledge(1,1,20,0,10.1)
        for i in range(1,5): sent(i,10.2)
        state.acknowledge(4,1,20,0b1110,10.25)
        before=state.cwnd
        self.assertGreater(state.loss_timer,10.25)
        state.fast_loss(10.25)
        self.assertFalse(state.repairs)
        state.acknowledge(5,5,20,0,10.28)
        self.assertEqual(state.loss_timer,float('inf'))
        self.assertGreaterEqual(state.cwnd,before)
        self.assertEqual(state.recover_through,-1)

    def test_selected_request_has_full_phase_after_short_admission(self):
        a,b=MLDSA65PrivateKey.generate(),MLDSA65PrivateKey.generate()
        sid,client,server=self.records()
        value=b'request'; mid=bytes(16)
        raw=client.seal(t.DATA+t.DATA_FIELDS.pack(mid,0,len(value))+value)
        message=t.Message(maximum=t.MAX_FILE_REQUEST)
        message.append(server.open(raw),0)
        now=[0.]
        with t.udp() as sock:
            sock.bind(('127.0.0.1',0))
            with t.FileReceiver(sock,b,a.public_key()) as receiver:
                receiver.table=Mock()
                receiver.table.expire.side_effect=lambda now,end:end
                receiver.table.packet.return_value=(('127.0.0.1',1234),sid,server,raw,message,True)
                def prepare(request):
                    self.assertEqual(request,value)
                    now[0]=200.
                    return t.PreparedReply(b'committed',lambda:None)
                with patch.object(t.time,'monotonic',side_effect=lambda:now[0]), patch.object(t,'read_packet',return_value=(None,)*5):
                    self.assertEqual(receiver.receive_request(prepare,600,admission_end=26.,end=900.),hashlib.sha256(value).digest())
                    self.assertEqual(receiver.retired.cached.sent,1)


if __name__ == '__main__': unittest.main()
