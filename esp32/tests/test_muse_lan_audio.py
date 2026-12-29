# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Muse's voice to a browser (components/muse/muse_lan_audio.c), its server on real sockets, and its page's proof."""

import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from host_sanitizers import sanitizer_flags

ROOT = Path(__file__).resolve().parents[1]
MUSE = ROOT / "components/muse"
HEADERS = ["esp_heap_caps.h", "esp_log.h", "esp_mac.h", "esp_netif.h", "esp_timer.h", "freertos/FreeRTOS.h",
           "freertos/idf_additions.h", "freertos/semphr.h", "freertos/task.h", "lwip/sockets.h", "mdns.h", "nvs.h",
           "psa/crypto.h", "secure_random.h"]


def mac(key: str, text: str) -> str:
    return hmac.new(key.encode(), text.encode(), hashlib.sha256).hexdigest()


class Stream:
    def __init__(self, sock: socket.socket, rest: bytes):
        self.sock, self.buf = sock, rest

    def packet(self, wait: float = 3):
        """(cut, samples), or None at its end."""
        self.sock.settimeout(wait)
        need = 12
        while True:
            if len(self.buf) >= 12:
                magic, cut, _, frames, _ = struct.unpack_from("<HHIHH", self.buf)
                assert magic == 0x4D55
                need = 12 + 2 * frames
                if len(self.buf) >= need:
                    pcm = struct.unpack_from(f"<{frames}h", self.buf, 12)
                    self.buf = self.buf[need:]
                    return cut, pcm
            try:
                got = self.sock.recv(65536)
            except ConnectionResetError:
                return None
            if not got:
                return None
            self.buf += got

    def heard(self) -> list:
        """Each chunk's value until it ends."""
        out, end = [], time.monotonic() + 8
        while (p := self.packet()) is not None:
            assert time.monotonic() < end, "it goes on"
            out += p[1][:1]
        return out


class LanAudio(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cc = shlex.split(os.environ.get("CC", "cc"))
        if not cc or shutil.which(cc[0]) is None:
            raise unittest.SkipTest("C compiler not available")
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        stage = Path(cls.tmp.name)
        for name in HEADERS:
            (stage / name).parent.mkdir(parents=True, exist_ok=True)
            (stage / name).write_text('#include "muse_lan_audio_fakes.h"\n')
        (stage / "sdkconfig.h").write_text("#define CONFIG_MUSE_LAN_AUDIO 1\n")
        cls.exe = stage / "lan_audio"
        built = subprocess.run(
            [*cc, "-std=gnu11", "-Wall", "-Wextra", "-Werror", *sanitizer_flags("-fno-sanitize-recover=all"), "-pthread",
             "-I", str(stage), "-I", str(ROOT / "tests"), "-I", str(MUSE), str(MUSE / "muse_lan_audio.c"),
             str(ROOT / "tests/muse_lan_audio_harness.c"), "-o", str(cls.exe)], capture_output=True, text=True)
        if built.returncode:
            raise AssertionError(built.stdout + built.stderr)

    def setUp(self) -> None:
        with socket.create_server(("127.0.0.1", 0)) as s:
            s.settimeout(20)
            self.err = tempfile.TemporaryFile("w+")
            self.proc = subprocess.Popen([str(self.exe), str(s.getsockname()[1])], stdout=self.err, stderr=self.err)
            self.addCleanup(self.finish)
            conn = s.accept()[0]
            conn.settimeout(20)
            self.line = conn.makefile("rw")
            conn.close()   # (the file keeps it open)

    def finish(self) -> None:
        self.line.close()
        try:
            code = self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            code = self.proc.wait()
        self.err.seek(0)
        said = self.err.read()
        self.err.close()
        self.assertEqual(code, 0, said)

    def say(self, word: str) -> int:
        self.line.write(word + "\n")
        self.line.flush()
        got = self.line.readline().split(" ")
        self.url = got[1].strip()
        return int(got[0])

    def until(self, word: str) -> int:
        """Its answer, once it isn't 0."""
        end = time.monotonic() + 8
        while not (got := self.say(word)):
            self.assertLess(time.monotonic(), end, word)
            time.sleep(0.01)
        return got

    def up(self) -> str:
        """On, with its link: the key."""
        self.port = self.until("url")
        found = re.fullmatch(r"http://127\.0\.0\.1:7780/#([0-9a-f]{32})", self.url)
        self.assertTrue(found, self.url)
        return found[1]

    def start(self) -> str:
        self.say("init")
        self.assertEqual(self.say("on"), 1)
        return self.up()

    def ask(self, path: str, keep: bool = False):
        end = time.monotonic() + 5
        while True:
            try:
                s = socket.create_connection(("127.0.0.1", self.port), 5)
                break
            except ConnectionRefusedError:   # the link shows a moment before the socket's there
                self.assertLess(time.monotonic(), end)
                time.sleep(0.02)
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        got = b""
        while b"\r\n\r\n" not in got:
            more = s.recv(65536)
            self.assertTrue(more, "no answer")
            got += more
        head, rest = got.split(b"\r\n\r\n", 1)
        status = int(head.split()[1])
        if keep and status == 200:
            self.addCleanup(s.close)
            return status, Stream(s, rest)
        while more := s.recv(65536):
            self.assertLess(time.monotonic(), end, "an answer with no end")
            rest += more
        s.close()
        return status, rest.decode()

    def proof(self, key: str, what: str, page: str, nonce: str = "") -> str:
        nonce = nonce or self.ask("/n")[1]
        return f"/{what}/{page}/{nonce}/{mac(key, what + nonce + page)}"

    def listen(self, key: str, page: str = "") -> Stream:
        status, stream = self.ask(self.proof(key, "s", page or secrets.token_hex(16)), keep=True)
        self.assertEqual(status, 200)
        self.until("listening")
        return stream

    def test_the_sound_goes_to_whoever_proves_the_key(self) -> None:
        key = self.start()
        self.assertEqual(self.say("say 5 0"), 0)          # nobody listens: the speaker's
        self.assertEqual(self.ask("/")[0], 200)
        stream = self.listen(key)
        self.assertEqual(self.say("say 7 0"), 1)          # the browser's: the speaker stays silent
        self.assertEqual(stream.packet(), (0, (7,) * 320))
        self.assertEqual(stream.packet(), (0, ()))        # a keepalive
        stream.sock.close()
        end = time.monotonic() + 5
        while self.say("say 7 0"):                        # it left: the speaker again
            self.assertLess(time.monotonic(), end)

    def test_what_isnt_proved_is_refused(self) -> None:
        key = self.start()
        page = secrets.token_hex(16)
        self.assertEqual(self.ask(self.proof(secrets.token_hex(16), "s", page))[0], 403)
        self.assertEqual(self.ask(self.proof(key, "s", page, secrets.token_hex(16)))[0], 403)   # not the gadget's nonce
        near = self.ask("/n")[1]                          # nor one of the right time, made up
        self.assertEqual(self.ask(self.proof(key, "s", page, near[:8] + secrets.token_hex(12)))[0], 403)
        self.assertEqual(self.ask(self.proof(key, "h", page).replace("/h/", "/s/"))[0], 403)
        self.assertEqual(self.ask("/s/x")[0], 403)
        for path in (f"/{key}", f"/{key}/s", "/x"):
            self.assertEqual(self.ask(path)[0], 404)
        s = socket.create_connection(("127.0.0.1", self.port), 5)   # longer than any it takes: let go
        s.sendall(b"GET /" + b"a" * 3000)
        with contextlib.suppress(ConnectionResetError):
            while s.recv(4096):
                pass
        s.close()
        once = self.proof(key, "h", page)
        self.assertEqual(self.ask(once)[0], 200)
        self.assertEqual(self.ask(once)[0], 403)          # a proof seen on the network, sent again
        self.assertEqual(self.say("listening"), 0)

    def test_a_proof_works_once_however_many_follow(self) -> None:
        key = self.start()
        page = secrets.token_hex(16)
        proofs = [self.proof(key, "h", page) for _ in range(12)]
        for turn in proofs[:9], proofs[9:]:
            self.assertEqual([self.ask(p)[0] for p in turn], [200] * len(turn))   # a new one always works
            self.assertEqual([self.ask(p)[0] for p in proofs[:9]], [403] * 9)

    def test_a_proof_works_after_weeks_without_one(self) -> None:
        key = self.start()
        page = secrets.token_hex(16)
        for days in 0, 25, 30, 60:
            self.say(f"later {days * 86400000}")
            self.assertEqual(self.ask(self.proof(key, "h", page))[0], 200, days)
        old = self.proof(key, "h", page)
        self.say(f"later {1 << 32}")                      # the 32 bits it carries say now again
        self.assertEqual(self.ask(old)[0], 403)

    def test_the_gadget_proves_itself_with_its_name(self) -> None:
        key = self.start()
        page, nonce = secrets.token_hex(16), self.ask("/n")[1]
        self.assertEqual(self.ask(self.proof(key, "h", page, nonce))[1],
                         f"muse-aabbcc.local {mac(key, 'H' + nonce + page)}")

    def test_off_new_link_and_an_owner_change_cut_the_listener_at_once(self) -> None:
        for word in ("off", "new", "forget"):
            with self.subTest(word=word):
                key = self.start()
                stream = self.listen(key)
                stream.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                for _ in range(400):                      # far behind, and never empty
                    self.say("say 1 0")
                self.say(word)
                self.assertEqual(self.say("listening"), 0)
                self.assertEqual(self.say("say 2 0"), 0)
                self.assertNotIn(2, stream.heard())
                self.assertEqual(self.say("is on"), word == "new")
                if word != "new":
                    self.say("on")
                now = self.up()
                self.assertEqual(now == key, word == "off")
                if word != "off":
                    self.assertEqual(self.ask(self.proof(key, "s", secrets.token_hex(16)))[0], 403)
                self.say("off")

    def test_a_quick_off_and_on_still_cuts(self) -> None:
        stream = self.listen(self.start())
        self.say("off")
        self.say("on")
        self.assertEqual(stream.heard(), [])

    def test_an_owner_change_before_the_start_leaves_it_off(self) -> None:
        self.start()
        self.assertEqual(self.say("saved on"), 1)
        # (a boot that finishes one: this run's own state, forgotten the same way)
        self.say("forget")
        self.say("init")
        self.assertEqual((self.say("is on"), self.say("url")), (0, 0))

    def test_a_link_that_cant_be_saved_isnt_given_out(self) -> None:
        key = self.start()
        self.say("nvs fails 1")
        self.assertEqual(self.say("new"), 0)
        self.assertEqual((self.say("url"), self.say("unsaved")), (0, 1))
        self.say("nvs fails 0")
        self.assertNotEqual(self.up(), key)               # (tried again on its own) the old one is dead all the same
        self.assertEqual(self.ask(self.proof(key, "h", secrets.token_hex(16)))[0], 403)
        self.assertEqual(self.say("unsaved"), 0)
        self.say("nvs fails 1")
        self.assertEqual(self.say("off"), 0)
        self.assertEqual((self.say("is on"), self.say("unsaved")), (0, 1))

    def test_another_takes_its_place_and_keeps_it(self) -> None:
        key = self.start()
        first, second = secrets.token_hex(16), secrets.token_hex(16)
        a = self.listen(key, first)
        b = self.listen(key, second)
        self.assertEqual(self.say("say 3 0"), 1)
        self.assertEqual(b.packet()[1][0], 3)
        self.assertEqual(a.heard(), [])
        self.assertEqual(self.ask(self.proof(key, "s", first))[0], 409)   # its reconnect doesn't take it back
        c = self.listen(key, second)                      # the same page coming back
        self.assertEqual(self.say("say 4 0"), 1)
        self.assertEqual(c.packet()[1][0], 4)
        self.assertEqual(self.ask(self.proof(key, "s", first))[0], 409)

    def test_the_speaker_never_plays_between_two_listeners(self) -> None:
        key = self.start()
        self.listen(key)
        for _ in range(5):
            path = self.proof(key, "s", secrets.token_hex(16))
            s = socket.create_connection(("127.0.0.1", self.port), 5)
            self.addCleanup(s.close)
            s.sendall(f"GET {path} HTTP/1.1\r\n\r\n".encode())
            self.assertEqual({self.say("say 1 0") for _ in range(200)}, {1})

    def test_a_cut_off_sound_and_a_mute(self) -> None:
        stream = self.listen(self.start())
        self.say("say 1 0")
        self.assertEqual(stream.packet(), (0, (1,) * 320))
        self.say("flush")
        self.assertEqual(stream.packet(), (1, ()))
        self.say("say 2 0")
        self.assertEqual(stream.packet(), (1, (2,) * 320))
        self.assertEqual(self.say("say 9 1"), 1)          # speaker off, or face down: silent there too
        self.assertEqual(stream.packet(), (2, ()))
        self.say("say 9 1")
        self.say("say 3 0")
        self.assertEqual(stream.packet(), (2, (3,) * 320))

    def test_a_stall_loses_no_cut(self) -> None:
        stream = self.listen(self.start())
        self.say("flush")
        for _ in range(3000):                             # past the ring and the sockets
            self.say("say 1 0")
        cuts = set()
        for _ in range(20):
            cuts.add(stream.packet()[0])
        self.assertEqual(cuts, {1})

    def test_silent_connections_dont_hold_up_the_sound(self) -> None:
        key = self.start()
        stream = self.listen(key)
        for _ in range(5):
            s = socket.create_connection(("127.0.0.1", self.port), 5)
            self.addCleanup(s.close)
            s.sendall(b"GET /")
        for i in range(20):
            at = time.monotonic()
            self.say(f"say {i + 1} 0")
            while (p := stream.packet()) and not p[1]:
                self.assertLess(time.monotonic() - at, 5)
            self.assertEqual(p[1][0], i + 1)
            self.assertLess(time.monotonic() - at, 0.5)
        self.assertEqual(self.ask("/")[0], 200)           # and they give way

    def test_it_serves_only_the_station(self) -> None:
        key = self.start()
        stream = self.listen(key)
        self.say("wifi 0")                                # off, asleep, or the setup hotspot
        self.assertEqual(stream.heard(), [])
        self.assertEqual((self.say("listening"), self.say("url"), self.say("is on")), (0, 0, 1))
        with self.assertRaises(ConnectionRefusedError):
            socket.create_connection(("127.0.0.1", self.port), 2)
        self.say("wifi 1")
        time.sleep(1.2)
        self.assertEqual(self.up(), key)
        self.listen(key)

    def test_its_name_comes_back_after_a_move_between_access_points(self) -> None:
        stream = self.listen(self.start())
        self.until("named")
        self.say("move")
        self.until("named")
        self.assertEqual(self.say("say 6 0"), 1)          # the listener stays
        self.assertEqual(stream.packet()[1][0], 6)

    def test_one_server_however_many_turn_it_on(self) -> None:
        self.say("init")
        self.assertEqual(self.say("on by many"), 1)

    def test_nothing_before_its_start(self) -> None:
        """SAFE mode and builds that never start Muse: the console's words turn nothing on."""
        self.assertEqual(self.say("console lan.audio=1"), 1)
        self.assertEqual((self.say("is on"), self.say("url"), self.say("say 1 0"), self.say("listening")), (0, 0, 0, 0))
        self.say("forget")
        self.say("flush")

    def test_the_console_never_prints_the_key(self) -> None:
        key = self.start()
        for word in ("lan.audio?", "lan.audio=1", "lan.audio=both"):
            self.assertEqual(self.say(f"console {word}"), 1)
        self.assertEqual(self.say("console lan.audio.x"), 0)
        self.err.seek(0)
        said = self.err.read()
        self.assertIn("@lan.audio on", said)
        self.assertNotIn(key, said)


PAGE = r"""
const vm=require('vm'),fs=require('fs'),src=fs.readFileSync(process.argv[2],'utf8').match(/<script>([\s\S]*)<\/script>/)[1];
const KEY='00112233445566778899aabbccddeeff',log={urls:[],replaced:null,texts:{}};
let mode=process.argv[3],macs=null;
const els={};const $=i=>els[i]||(els[i]={value:'60',checked:true,textContent:''});
const reply=(status,body)=>({status,ok:status===200,text:async()=>body,body:{getReader:()=>({read:()=>new Promise((_,no)=>{log.reading=(log.reading||0)+1;log.drop=no})})}});
class Ctx{constructor(){this.state=mode==='suspended'?'suspended':'running';this.currentTime=0;this.destination={}}
 resume(){return Promise.resolve()}close(){this.state='closed'}createMediaStreamDestination(){return{stream:{}}}}
if(mode==='broken')Ctx.prototype.close=()=>{throw new Error('InvalidStateError')};
const fetch=async(u,o)=>{log.urls.push(u);
 if(o.signal.aborted)throw 0;
 const name=u.startsWith('http://muse-aabbcc.local');
 if(u.endsWith('/n'))return reply(200,'0'.repeat(32));
 const[, what,me,n]=u.replace(/^http:\/\/[^/]*/,'').split('/');
 if(what==='h')return reply(200,'muse-aabbcc.local '+(name&&mode==='impostor'?'0'.repeat(64):vm.runInContext(`mac('H${n}${me}')`,box)));
 return new Promise((ok,no)=>{o.signal.addEventListener('abort',()=>{log.aborted=1;no(0)});
  ok(reply(mode==='displaced'?409:mode==='refused'?403:200,''))})};
const box=vm.createContext({document:{getElementById:$,addEventListener(){}},fetch,AbortController,TextEncoder,crypto:globalThis.crypto,
 location:{hash:'#'+KEY,hostname:'192.168.1.5',port:'7780',replace(u){log.replaced=u}},AudioContext:Ctx,performance,
 Audio:class{play(){return mode==='noplay'?Promise.reject(new Error('no')):mode==='stuck'?new Promise(()=>{}):Promise.resolve()}pause(){}},setInterval(){},
 setTimeout:(f,ms)=>setTimeout(f,Math.min(ms,ms>=4000?100000:5)),clearTimeout,Uint8Array,Int32Array,DataView,Int16Array});
(async()=>{
 vm.runInContext(src,box);await new Promise(r=>setTimeout(r,60));
 log.mac=vm.runInContext(`mac('s'+'0'.repeat(32)+'1'.repeat(32))`,box);log.long=vm.runInContext(`hex(sha(new TextEncoder().encode('a'.repeat(200))))`,box);
 if(!['name','impostor'].includes(mode)){
  await $('go').onclick();await new Promise(r=>setTimeout(r,80));
  if(mode==='twice'||mode==='broken'){await $('go').onclick();await $('go').onclick();await new Promise(r=>setTimeout(r,80))}
  log.state=vm.runInContext('state',box);log.running=vm.runInContext('!!run',box);log.bg=$('bg').checked}
 log.streams=log.urls.filter(u=>u.startsWith('/s/')).length;delete log.drop;
 console.log(JSON.stringify(log));process.exit(0)})();
"""


@unittest.skipUnless(shutil.which("node"), "node not available")
class LanAudioPage(unittest.TestCase):
    KEY = "00112233445566778899aabbccddeeff"

    def page(self, mode: str) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "page.cjs"
            script.write_text(PAGE)
            ran = subprocess.run(["node", str(script), str(MUSE / "muse_lan_audio.html"), mode], capture_output=True,
                                 text=True, timeout=60)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        got = json.loads(ran.stdout)
        for url in got["urls"]:
            self.assertNotIn(self.KEY, url)               # the key never leaves the page
        return got

    def test_its_proof_is_hmac_sha256(self) -> None:
        got = self.page("name")
        self.assertEqual(got["mac"], mac(self.KEY, "s" + "0" * 32 + "1" * 32))
        self.assertEqual(got["long"], hashlib.sha256(b"a" * 200).hexdigest())

    def test_it_moves_only_to_a_name_that_proves_the_key(self) -> None:
        self.assertEqual(self.page("name")["replaced"], f"http://muse-aabbcc.local:7780/#{self.KEY}")
        self.assertIsNone(self.page("impostor")["replaced"])

    def test_it_stops_for_good_when_another_listens_or_the_link_is_old(self) -> None:
        self.assertEqual([self.page("displaced")[k] for k in ("running", "streams")], [False, 1])
        self.assertEqual([self.page("refused")[k] for k in ("running", "streams")], [False, 2])

    def test_it_connects_only_while_it_can_play(self) -> None:
        self.assertEqual([self.page("suspended")[k] for k in ("running", "streams")], [True, 0])
        got = self.page("noplay")                         # no background audio: played by the page itself
        self.assertEqual([got[k] for k in ("running", "streams", "bg")], [True, 1, False])

    def test_stop_and_listen_again_leaves_one_connection(self) -> None:
        got = self.page("twice")
        self.assertEqual((got["streams"], got["reading"], got["aborted"]), (2, 2, 1))

    def test_the_button_works_whatever_the_phones_audio_does(self) -> None:
        self.assertEqual([self.page("stuck")[k] for k in ("running", "streams", "bg")], [True, 1, False])
        self.assertEqual([self.page("broken")[k] for k in ("running", "streams")], [True, 2])


if __name__ == "__main__":
    unittest.main()
