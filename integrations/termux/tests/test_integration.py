#!/usr/bin/env python3
"""Linux host fixtures only. No adb, Android device, UID or SELinux acceptance."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1]
MKSH = os.environ['MKSH']
TOYBOX = os.environ['TOYBOX']
BOOT = '12345678-1234-1234-1234-123456789abc'

class PublisherFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=os.environ['INTEGRATION_WORK'])
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.app = self.root/'app'
        self.dest = self.app/'files/home/.config/tablet-daemon'
        self.dest.mkdir(parents=True)
        for d in [self.app, *self.dest.parents]:
            if d == self.root: break
            d.chmod(0o700)
        self.dest.chmod(0o700)
        self.clock = self.root/'uptime'
        self.clock.write_text('1000.25 0.00\n')
        self.calls = self.root/'calls'
        runas = self.root/'run-as'
        runas.write_text('#!/bin/sh\nprintf x >>"'+str(self.calls)+'"\n[ ! -e "'+str(self.root/'deny')+'" ] || exit 1\n[ "$1" = com.termux ] || exit 1\nshift\nexec "$@"\n')
        runas.chmod(0o700)
        self.text = ''
        if (SOURCE/'health-publisher.sh').exists():
            self.text = (SOURCE/'health-publisher.sh').read_text().split('# CLI entry.')[0]
            self.text = self.text.replace('/system/bin/run-as',str(runas)).replace('/system/bin/sh',MKSH).replace('/system/bin/toybox',TOYBOX)
            self.text = self.text.replace('/data/data/com.termux',str(self.app)).replace('/proc/uptime',str(self.clock))
        self.tools=self.root/'tools'; self.tools.mkdir(); (self.tools/'toybox').symlink_to(TOYBOX); (self.tools/'cat').symlink_to(TOYBOX)
        self.prefix = self.text.replace('/system/bin/cat',str(self.tools/'cat'))+'\nPATH='+str(self.tools)+':/usr/bin:/bin\nBOOT='+BOOT+'\n'

    def run_shell(self, body):
        r = subprocess.run([MKSH,'-c',self.prefix+body],text=True,capture_output=True,timeout=30)
        self.assertEqual(r.returncode,0,r.stdout+r.stderr)
        return r

class Publisher(PublisherFixture):
    def test_blocked_writer_is_bounded_and_advisory(self):
        runas=self.root/'run-as'
        runas.write_text(runas.read_text().replace('shift\nexec', 'printf "%s\\n" "$@" >"'+str(self.root/'runas.args')+'"\nshift\nexec'))
        blocked=self.root/'blocked-cat'
        completed=self.root/'transfer-completed'
        blocked.write_text('#!/bin/sh\nsleep 6\nprintf finished >"'+str(completed)+'"\n'); blocked.chmod(0o700)
        self.prefix=self.prefix.replace(str(self.tools/'cat'),str(blocked))
        self.run_shell('publish healthy 321 654; printf survived')
        # The transfer must be cancelled before its self-expiring completion,
        # without falsely asserting a deadline for stat/path/exec operations.
        self.assertFalse(completed.exists())
        self.assertEqual(list(self.dest.glob('.health.json.new.*')),[], 'the app shell must survive timeout to clean its owned temp')
        args=(self.root/'runas.args').read_text().splitlines()
        self.assertEqual(args[1:3],[MKSH,'-c'])
        self.assertFalse((self.dest/'health.json').exists())

    def test_protected_writer_publishes_json(self):
        self.run_shell('publish healthy 321 654\n')
        self.assertTrue((self.dest/'health.json').exists(), 'publisher must create health.json')
        self.assertEqual(json.loads((self.dest/'health.json').read_text()),dict(version=1,boot_id=BOOT,uptime_ms=1000250,watch_pid=321,child_pid=654,state='healthy'))
        self.assertEqual((self.dest/'health.json').stat().st_mode & 0o777,0o600)

    def test_long_uptime_throttle_failures_and_validation(self):
        (self.root/'deny').touch()
        self.clock.write_text('30000000.25 0.00\n')
        self.run_shell('''publish healthy 321 654
printf '30000015.24 0.00\\n' >"'''+str(self.clock)+'''"
publish failure 0 0
printf '30000015.25 0.00\\n' >"'''+str(self.clock)+'''"
publish failure 0 0
publish stopped 0 0
''')
        self.assertEqual(self.calls.read_text(),'xx')
        (self.root/'deny').unlink()
        self.run_shell('publish healthy 321 654')
        self.assertEqual(json.loads((self.dest/'health.json').read_text())['uptime_ms'],30000015250)
        self.calls.unlink()
        self.run_shell('publish invalid 1 2; publish healthy "1;sh" 2; BOOT=bad; publish healthy 1 2')
        self.assertFalse(self.calls.exists())

    def test_writer_rejects_unsafe_paths_and_cleans_owned_temp(self):
        sentinel=self.root/'sentinel'; sentinel.write_text('keep')
        target=self.dest/'health.json'
        for kind in ('symlink','hardlink','mode','directory','owner'):
            with self.subTest(kind=kind):
                if kind=='symlink': target.symlink_to(sentinel)
                if kind=='hardlink': os.link(sentinel,target)
                if kind=='mode': target.write_text('old'); target.chmod(0o644)
                if kind=='directory': target.mkdir()
                if kind=='owner': target.write_text('old'); target.chmod(0o600); os.chown(target,12345,12345)
                self.run_shell('publish healthy 321 654')
                self.assertEqual(sentinel.read_text(),'keep')
                if target.is_dir(): target.rmdir()
                else: target.unlink()
        self.dest.chmod(0o755)
        self.run_shell('publish healthy 321 654')
        self.assertFalse(target.exists())
        self.dest.chmod(0o700)
        original=self.prefix
        self.prefix=self.prefix.replace('tmp=.health.json.new.$$', 'tmp=.health.json.new.collision')
        temp=self.dest/'.health.json.new.collision'; temp.write_text('keep')
        self.run_shell('publish healthy 321 654')
        self.assertEqual(temp.read_text(),'keep')
        self.assertFalse(target.exists())
        temp.unlink()
        self.prefix=self.prefix.replace(str(self.tools/'cat')+' >&3 || exit 1','/bin/false >&3 || exit 1')
        self.run_shell('publish healthy 321 654')
        self.assertFalse(temp.exists())
        self.prefix=original
        actual=self.dest.with_name('real'); self.dest.rename(actual); self.dest.symlink_to(actual)
        self.run_shell('publish healthy 321 654')
        self.assertFalse((actual/'health.json').exists())

    def test_manager_status_is_only_source_of_healthy_pids(self):
        status=self.root/'manager.status'; code=self.root/'manager.code'
        manager=self.root/'service.sh'
        manager.write_text('[ "$1" = status ] || exit 99\ncat "'+str(status)+'"\nexit "$(cat "'+str(code)+'")"\n')
        self.prefix+='SERVICE='+str(manager)+'\n'
        bindir=self.root/'bin'; bindir.mkdir(); (bindir/'toybox').symlink_to(TOYBOX)
        self.prefix+='PATH='+str(bindir)+':/usr/bin:/bin\n'
        good=f'watch=exact watch_pid=321 watch_start=12 child=exact child_pid=654 child_start=34 lock=yes failure=no boot={BOOT} uid=2000 context=u:r:shell:s0\n'
        for row,rc,expected in [(good,0,'healthy'),(good,1,'failure'),(good,3,'stopped'),(good.replace('child=exact','child=gate'),0,'failure'),(good.replace(BOOT,'00000000-0000-0000-0000-000000000000'),0,'failure'),(good+'extra\n',0,'failure'),(good.replace('watch_pid=321','watch_pid=03'),0,'failure'),(good.replace('lock=yes','lock=no'),0,'failure'),(good.replace('failure=no','failure=yes'),0,'failure'),(good.replace('uid=2000','uid=0'),0,'failure')]:
            with self.subTest(row=row,rc=rc):
                status.write_text(row); code.write_text(str(rc))
                self.run_shell('sample')
                data=json.loads((self.dest/'health.json').read_text())
                self.assertEqual(data['state'],expected)
                self.assertEqual((data['watch_pid'],data['child_pid']),(321,654) if expected=='healthy' else (0,0))


class PublisherObservations(PublisherFixture):
    """Real sample/parser/timeout; manager responses are explicit host fixtures."""
    def setUp(self):
        super().setUp()
        self.status = self.root/'manager.status'
        self.code = self.root/'manager.code'
        manager = self.root/'service.sh'
        self.manager = manager
        manager.write_text('[ "$1" = status ] || exit 99\ncat "'+str(self.status)+'"\nexit "$(cat "'+str(self.code)+'")"\n')
        self.prefix += 'SERVICE='+str(manager)+'\n'
        self.good = f'watch=exact watch_pid=321 watch_start=12 child=exact child_pid=654 child_start=34 lock=yes failure=no boot={BOOT} uid=2000 context=u:r:shell:s0\n'
        self.busy = 'watch=transition child=transition birth=busy\n'

    def response(self, row, code):
        self.status.write_text(row)
        self.code.write_text(str(code))

    def test_birth_busy_does_not_call_publish(self):
        self.response(self.busy, 1)
        result = self.run_shell('publish() { printf "publish_called state=%s watch=%s child=%s\\n" "$1" "$2" "$3"; }; sample')
        self.assertEqual(result.stdout, '', 'a locked status snapshot is not evidence of core failure')

    def test_status_timeout_does_not_call_publish_or_change_last(self):
        # Validate the real fixture toybox's default timeout convention, not
        # GNU timeout assumptions or a shim which simply returns a guessed code.
        result = self.run_shell('toybox timeout 0.05 /bin/sleep 1; printf "timeout_result=%s\\n" "$?"')
        self.assertEqual(result.stdout, 'timeout_result=124\n')
        self.manager.write_text('printf "watch=exact incomplete\\n"\nexec /bin/sleep 6\n')
        result = self.run_shell('''publish() { printf "publish_called state=%s\\n" "$1"; }
last=1000.25
sample
printf 'last=%s\\n' "$last"
''')
        self.assertEqual(result.stdout, 'last=1000.25\n')

    def test_only_exact_birth_busy_with_exit_one_is_unobserved(self):
        rows = [self.busy.replace('birth=busy', 'birth=busy-extra'),
                'prefix '+self.busy, self.busy+'extra\n',
                self.busy.replace(' ', '  ', 1), self.busy.replace(' ', '\t', 1),
                self.busy.replace('\n', '\r\n'), self.busy.rstrip()+' ',
                'watch=transition child=transition\n', '', self.good]
        cases = [(row, 1, 'failure') for row in rows]
        # A copied transition substring cannot override explicit failure,
        # unknown identity, an exit-0 malformed snapshot, or confirmed stop.
        cases += [(self.busy, rc, 'stopped' if rc == 3 else 'failure')
                  for rc in (0, 2, 3, 4, 125, 126, 127, 137, 143, 255)]
        cases += [(self.good, 0, 'healthy'), (self.good, 3, 'stopped'),
                  (self.good, 2, 'failure'), (self.good, 4, 'failure'),
                  ('', 2, 'failure'), ('', 4, 'failure')]
        for row, code, expected in cases:
            with self.subTest(row=row, code=code):
                self.response(row, code)
                result = self.run_shell('publish() { printf "%s %s %s\\n" "$1" "$2" "$3"; }; sample')
                pids = '321 654' if expected == 'healthy' else '0 0'
                self.assertEqual(result.stdout, expected+' '+pids+'\n')

    def test_busy_first_samples_create_no_heartbeat_or_cap(self):
        self.response(self.busy, 1)
        result = self.run_shell('sample; sample; printf "last=%s\\n" "${last-unset}"')
        self.assertEqual(result.stdout, 'last=unset\n')
        self.assertFalse((self.dest/'health.json').exists())
        self.assertFalse(self.calls.exists())

    def test_repeated_busy_keeps_real_heartbeat_age_and_publish_slot(self):
        import shlex
        self.response(self.good, 0)
        heartbeat = self.dest/'health.json'
        original = self.root/'original.json'
        result = self.run_shell('''sample
cp '''+shlex.quote(str(heartbeat))+' '+shlex.quote(str(original))+'''
# Continuous missing observations must grow stale, not renew healthy/failure.
printf '%s' '''+shlex.quote(self.busy)+' >'+shlex.quote(str(self.status))+'''
printf 1 >'''+shlex.quote(str(self.code))+'''
for now in 1015.25 1030.25 10000.25; do
 printf '%s 0.00\\n' "$now" >'''+shlex.quote(str(self.clock))+'''
 sample
done
cmp '''+shlex.quote(str(heartbeat))+' '+shlex.quote(str(original))+''' || exit 1
printf 'last=%s\\n' "$last"
printf '%s' '''+shlex.quote(self.good)+' >'+shlex.quote(str(self.status))+'''
printf 0 >'''+shlex.quote(str(self.code))+'''
sample
''')
        self.assertEqual(result.stdout, 'last=1000.25\n')
        self.assertEqual(json.loads(original.read_text())['uptime_ms'], 1000250)
        self.assertEqual(json.loads(heartbeat.read_text())['uptime_ms'], 10000250)
        self.assertEqual(json.loads(heartbeat.read_text())['state'], 'healthy')
        self.assertEqual(self.calls.read_text(), 'xx', 'only the two observed healthy samples may reach run-as')

    def test_real_timeout_keeps_heartbeat_and_does_not_consume_cap(self):
        import shlex
        self.response(self.good, 0)
        original_manager = self.root/'original-service.sh'
        original_manager.write_text(self.manager.read_text())
        heartbeat = self.dest/'health.json'
        original = self.root/'original.json'
        result = self.run_shell('''sample
cp '''+shlex.quote(str(heartbeat))+' '+shlex.quote(str(original))+'''
printf 'exec /bin/sleep 6\\n' >'''+shlex.quote(str(self.manager))+'''
printf '1015.25 0.00\\n' >'''+shlex.quote(str(self.clock))+'''
sample
cmp '''+shlex.quote(str(heartbeat))+' '+shlex.quote(str(original))+''' || exit 1
printf 'last=%s\\n' "$last"
cp '''+shlex.quote(str(original_manager))+' '+shlex.quote(str(self.manager))+'''
# The recovered observation is publishable immediately at this same uptime.
sample
''')
        self.assertEqual(result.stdout, 'last=1000.25\n')
        self.assertEqual(json.loads(original.read_text())['uptime_ms'], 1000250)
        self.assertEqual(json.loads(heartbeat.read_text())['uptime_ms'], 1015250)
        self.assertEqual(json.loads(heartbeat.read_text())['state'], 'healthy')
        self.assertEqual(self.calls.read_text(), 'xx')


class PublisherProcess(PublisherFixture):

    def setUp(self):
        super().setUp()
        import shlex
        self.base=self.root/'base'; self.base.mkdir(mode=0o700)
        self.script=self.base/'health-publisher.sh'
        self.bindir=self.root/'bin'; self.bindir.mkdir()
        (self.bindir/'toybox').symlink_to(TOYBOX)
        enforce=self.bindir/'getenforce'; enforce.write_text('#!/bin/sh\necho Enforcing\n'); enforce.chmod(0o700)
        self.hostboot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        self.context='host-fixture-context'
        context_file=self.root/'context'; context_file.write_text(self.context+'\n')
        text=(SOURCE/'health-publisher.sh').read_text()
        text=text.replace('/system/bin/run-as',str(self.root/'run-as')).replace('/system/bin/sh',MKSH).replace('/system/bin/toybox',TOYBOX).replace('/system/bin/cat',str(self.tools/'cat'))
        text=text.replace('/data/data/com.termux',str(self.app)).replace('/data/local/tmp/private-adbd',str(self.base))
        text=text.replace('PATH=/system/bin:/system/xbin','PATH='+str(self.bindir)+':/usr/bin:/bin')
        text=text.replace('EXPECT_UID=2000','EXPECT_UID='+str(os.getuid())).replace('EXPECT_CONTEXT=u:r:shell:s0','EXPECT_CONTEXT='+shlex.quote(self.context))
        # Test clock only; real /proc identity, argv, starttime and locks remain.
        text=text.replace('/proc/$$/attr/current',str(context_file)).replace('/proc/$p/attr/current',str(context_file))
        text=text.replace('/proc/uptime',str(self.clock))
        self.script.write_text(text); self.script.chmod(0o700)
        self.manager=self.base/'service.sh'
        self.manager.write_text('[ "$1" = status ] || exit 99\ncat "'+str(self.root/'manager.status')+'"\nexit "$(cat "'+str(self.root/'manager.code')+'")"\n'); self.manager.chmod(0o700)
        (self.root/'manager.status').write_text(f'watch=exact watch_pid=321 watch_start=12 child=exact child_pid=654 child_start=34 lock=yes failure=no boot={self.hostboot} uid={os.getuid()} context={self.context}\n')
        (self.root/'manager.code').write_text('0')
        self.pidfd=None
        self.addCleanup(self.cleanup_watch)

    def call(self,cmd):
        return subprocess.run([MKSH,str(self.script),cmd],capture_output=True,text=True,timeout=12)

    def cleanup_watch(self):
        import signal
        if self.pidfd is not None:
            try: signal.pidfd_send_signal(self.pidfd,signal.SIGKILL)
            except ProcessLookupError: pass
            os.close(self.pidfd); self.pidfd=None
        # An owned, newly created fixture dir: verify no live argv points into it.
        import time
        for _ in range(30):
            live=[]
            for proc in Path('/proc').glob('[0-9]*'):
                try:
                    argv=(proc/'cmdline').read_bytes().split(b'\0')
                    state=(proc/'stat').read_text().rsplit(') ',1)[1].split()[0]
                    if state!='Z' and str(self.script).encode() in argv: live.append(proc.name)
                except OSError: pass
            if not live: return
            time.sleep(.1)
        self.fail('live fixture processes: '+','.join(live))

    def capture_handle(self):
        # Open the pidfd before tests can kill or corrupt any state; no raw kills.
        record=(self.base/'health.watch').read_text().split()
        pid=int(record[0]); self.pidfd=os.pidfd_open(pid)
        self.assertIn(str(self.script).encode(),Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0'))
        return pid

    def await_health(self,predicate):
        import time
        until=time.monotonic()+8
        while time.monotonic()<until:
            try:
                data=json.loads((self.dest/'health.json').read_text())
                if predicate(data): return data
            except (OSError,ValueError): pass
            time.sleep(.05)
        self.fail('health predicate timed out')

    def test_invalid_boot_record_is_not_reconciled_as_dead(self):
        record=self.base/'health.watch'; original='999999 1 bad-boot\n'
        record.write_text(original); record.chmod(0o600)
        r=self.call('ensure')
        if r.returncode==0 and record.exists(): self.capture_handle()
        self.assertEqual(r.returncode,2,r.stdout+r.stderr)
        self.assertEqual(record.read_text(),original)

    def test_concurrent_ensure_keeps_one_exact_publisher(self):
        calls=[subprocess.Popen([MKSH,str(self.script),'ensure'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) for _ in range(4)]
        results=[(p.communicate(timeout=12),p.returncode) for p in calls]
        self.capture_handle()
        self.assertTrue(any(code==0 for _,code in results),results)
        self.assertTrue(all(code in (0,2) for _,code in results),results)
        live=[]
        for p in Path('/proc').glob('[0-9]*'):
            try:
                argv=(p/'cmdline').read_bytes().split(b'\0')
                fields=(p/'stat').read_text().rsplit(') ',1)[1].split()
                # mksh command-substitution forks temporarily inherit argv.
                # Detached publishers, unlike these helpers, are SID leaders.
                if argv==[MKSH.encode(),str(self.script).encode(),b'watch',b''] and fields[3]==p.name and fields[0]!='Z': live.append(p.name)
            except OSError: pass
        self.assertEqual(len(live),1)
        self.assertEqual(self.call('status').returncode,0)

    def test_stop_only_terminates_exact_publisher(self):
        r=self.call('ensure'); self.assertEqual(r.returncode,0,r.stdout+r.stderr)
        self.capture_handle()
        self.await_health(lambda h:h['state']=='healthy')
        r=self.call('stop'); self.assertEqual(r.returncode,0,r.stdout+r.stderr)
        self.assertEqual(self.call('status').returncode,1)
        self.assertFalse((self.base/'health.watch').exists())
        self.assertEqual((self.root/'manager.code').read_text(),'0')
        self.assertEqual(self.call('stop').returncode,0)

    def test_live_mismatched_record_never_signalled_or_overwritten(self):
        sleeper=subprocess.Popen(['/bin/sleep','30'])
        self.addCleanup(sleeper.wait)
        self.addCleanup(lambda: sleeper.poll() is None and sleeper.kill())
        stamp=Path(f'/proc/{sleeper.pid}/stat').read_text().rsplit(') ',1)[1].split()[19]
        record=self.base/'health.watch'; original=f'{sleeper.pid} {stamp} {self.hostboot}\n'
        record.write_text(original); record.chmod(0o600)
        self.assertEqual(self.call('ensure').returncode,2)
        self.assertEqual(self.call('stop').returncode,2)
        self.assertIsNone(sleeper.poll())
        self.assertEqual(record.read_text(),original)

    def test_real_core_watch_death_cannot_refresh_healthy(self):
        # Reuse the lifecycle's real /proc/ELF/lock fixture.
        import importlib.util
        import signal
        path=SOURCE.parents[1]/'lifecycle/tests/test_service.py'
        spec=importlib.util.spec_from_file_location('integration_core_fixture',path)
        fixture=importlib.util.module_from_spec(spec); spec.loader.exec_module(fixture)
        fixture.SHELL=MKSH; fixture.TOYBOX=TOYBOX
        previous=os.environ.get('FIXTURE_WORK'); os.environ['FIXTURE_WORK']=os.environ['INTEGRATION_WORK']
        def restore():
            if previous is None: os.environ.pop('FIXTURE_WORK',None)
            else: os.environ['FIXTURE_WORK']=previous
        self.addCleanup(restore)
        core=fixture.ServiceTests()
        def cleanup_core():
            import shutil
            core.doCleanups()
            if hasattr(core,'root'): shutil.rmtree(core.root,ignore_errors=True)
        self.addCleanup(cleanup_core)
        core.setUp()
        source=core.script.read_text().replace('ps -A -o PID,NAME','ps -A -o pid=,comm=')
        core.script.write_text(source)
        self.script.write_text(self.script.read_text().replace('SERVICE=$BASE/service.sh','SERVICE='+str(core.script)).replace('EXPECT_CONTEXT=host-fixture-context','EXPECT_CONTEXT=fixture-context'))
        (self.root/'context').write_text('fixture-context\n')
        r=core.call('start'); self.assertEqual(r.returncode,0,r.stdout+r.stderr)
        core.await_running()
        r=self.call('ensure'); self.assertEqual(r.returncode,0,r.stdout+r.stderr); self.capture_handle()
        data=self.await_health(lambda h:h['state']=='healthy')
        self.assertEqual(data['watch_pid'],int((core.base/'v2.watch').read_text().split()[0]))
        self.assertEqual(data['child_pid'],int((core.base/'v2.child').read_text().split()[0]))
        core.signal_record('watch',signal.SIGKILL)
        self.clock.write_text('1015.25 0.00\n')
        self.await_health(lambda h:h['state']=='failure')
        self.assertEqual(len((core.base/'launches').read_text().splitlines()),1)
        self.assertTrue(core.is_alive(data['child_pid']))
        self.assertEqual(core.call('stop').returncode,0)
        self.clock.write_text('1030.25 0.00\n')
        self.await_health(lambda h:h['state']=='stopped')

    def test_detached_singleton_restart_and_staleness(self):
        import signal
        import time
        r=self.call('ensure'); self.assertEqual(r.returncode,0,r.stdout+r.stderr)
        self.assertTrue((self.base/'health.watch').exists(),'ensure must detach a recorded publisher')
        first=self.capture_handle()
        self.await_health(lambda h:h['state']=='healthy')
        r=self.call('ensure'); self.assertEqual(r.returncode,0,r.stdout+r.stderr)
        self.assertEqual(int((self.base/'health.watch').read_text().split()[0]),first)
        self.assertEqual(self.call('status').returncode,0)
        self.clock.write_text('1015.25 0.00\n')
        self.await_health(lambda h:h['uptime_ms']==1015250)
        (self.root/'manager.code').write_text('1')
        self.clock.write_text('1030.25 0.00\n')
        self.await_health(lambda h:h['state']=='failure')
        signal.pidfd_send_signal(self.pidfd,signal.SIGKILL)
        os.close(self.pidfd); self.pidfd=None
        time.sleep(.3)
        before=(self.dest/'health.json').read_bytes()
        self.clock.write_text('1060.25 0.00\n'); time.sleep(1.2)
        self.assertEqual((self.dest/'health.json').read_bytes(),before)
        self.assertNotEqual(self.call('status').returncode,0)
        r=self.call('ensure'); self.assertEqual(r.returncode,0,r.stdout+r.stderr)
        self.capture_handle()
        self.await_health(lambda h:h['uptime_ms']==1060250)


class WrapperFixture(unittest.TestCase):
    profile = 'phone'

    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir=os.environ['INTEGRATION_WORK']); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name); self.app=self.root/'app'
        self.home=self.app/'files/home'; self.prefix=self.app/'files/usr'
        self.state=self.home/'.config/tablet-daemon'
        (self.prefix/'bin').mkdir(parents=True); self.state.mkdir(parents=True)
        for d in [self.app,self.app/'files',self.home,self.home/'.config',self.state,self.prefix,self.prefix/'bin']: d.chmod(0o700)
        (self.state/'device.serial').write_text('test-serial\n'); (self.state/'device.serial').chmod(0o600)
        self.adblog=self.root/'adb.jsonl'
        shim=self.prefix/'bin/adb'
        shim.write_text('''#!/usr/bin/python3
import json,os,subprocess,sys
from pathlib import Path
root=Path(__file__).resolve().parents[4]
args=sys.argv[1:]
try: os.fstat(9); fd9=True
except OSError: fd9=False
with (root/'adb.jsonl').open('a') as f: f.write(json.dumps(dict(args=args,fd9=fd9,home=os.environ.get('HOME'),keys=os.environ.get('ADB_VENDOR_KEYS'),mdns=os.environ.get('ADB_MDNS_AUTO_CONNECT')))+'\\n')
if 'connect' in args and (root/'connect.reply').exists():
 reply=root/'connect.reply'
 sys.stdout.write(reply.read_text())
 reply.unlink()
 if (root/'connect.append').exists():
  log=Path(__file__).resolve().parents[1]/'tmp'/('adb.'+str(os.getuid())+'.log')
  with log.open('a') as fh: fh.write((root/'connect.append').read_text())
  (root/'connect.append').unlink()
elif 'pair' in args:
 (root/'pair.count').write_text('once')
 print('Successfully paired to '+args[-1])
elif 'keygen' in args:
 p=Path(args[-1]); p.write_text('fixture-key-not-cryptographic'); p.chmod(0o600); p.with_suffix('.pub').write_text('fixture-public'); p.with_suffix('.pub').chmod(0o600)
elif args[-1]=='transport-id':
 assert args[4:6]==['-s','127.0.0.1:37001']
 transport=root/'transport.id'
 print(transport.read_text() if transport.exists() else '73')
elif 'get-state' in args: print('device')
elif 'shell' in args:
 command=args[-1]
 if command=='ro.serialno' or command=='getprop ro.serialno': print((root/'actual.serial').read_text().strip())
 elif command=='-u' or command=='id -u': print((root/'actual.uid').read_text().strip())
 elif any('/system/bin/sh /data/local/tmp/'+base+'/service.sh ' in command for base in ('private-adbd', 'hermes-private-adb')):
  if (root/'client.response').exists() and 'service.sh recover' in command:
   sys.stdout.buffer.write((root/'client.response').read_bytes())
   sys.exit(int((root/'client.code').read_text()))
  for base in ('private-adbd', 'hermes-private-adb'):
   command=command.replace('/system/bin/sh /data/local/tmp/'+base+'/', '/bin/sh '+str(root)+'/')
  for probe, field in (('/system/bin/getprop ro.serialno','serial'),('/system/bin/id -u','uid')):
   observed=root/('inline.'+field)
   command=command.replace(probe,'cat '+str(observed if observed.exists() else root/('actual.'+field)))
  sys.exit(subprocess.call(['/bin/sh','-c',command],stdin=subprocess.DEVNULL))
'''); shim.chmod(0o700)
        (self.root/'actual.serial').write_text('test-serial\n')
        (self.root/'actual.uid').write_text('2000\n')
        (self.root/'remote.code').write_text('0')
        (self.root/'publisher.code').write_text('0')
        (self.root/'service.sh').write_text('''#!/bin/sh
printf '%s\\n' "$1" >>"${0%/*}/remote.calls"
case "$1" in
 status) exit 0 ;;
 recover)
  [ ! -f "${0%/*}/delay" ] || sleep 1.5
  r=$(cat "${0%/*}/remote.code")
  if [ "$r" = 2 ] && [ ! -e "${0%/*}/legacy" ]; then
   printf 'private-adbd-recover-v1:refused\\n'
  fi
  exit "$r" ;;
 *) exit 99 ;;
esac
''')
        (self.root/'health-publisher.sh').write_text('''#!/bin/sh
[ "$1" = ensure ] || exit 99
printf 'publisher ensure\\n' >>"${0%/*}/remote.calls"
exit "$(cat "${0%/*}/publisher.code")"
''')
        self.script=self.root/'private-adbd'
        source = SOURCE/'private-adbd'
        logical = self.app
        if self.profile == 'tablet':
            source = self.root/'tablet-build'
            subprocess.run([sys.executable, str(SOURCE/'build-wrapper.py'), 'tablet', str(source),
                            '--serial-file', str(self.state/'device.serial')], check=True)
            (self.state/'device.serial').unlink()  # The fixed identity needs no additional on-device file.
            logical = self.root/'logical-app'
            logical.symlink_to(self.app, target_is_directory=True)
            keys = self.home/'.android'
            keys.mkdir(mode=0o700)
            for key in ('adbkey', 'adbkey.pub'):
                (keys/key).write_text('fixture only\n')
                (keys/key).chmod(0o600)
        text = source.read_text().replace('/data/data/com.termux', str(logical))
        text = text.replace('/data/user/0/com.termux', str(self.app))
        text=text.replace('export PATH="$PREFIX/bin:/system/bin"','export PATH="$PREFIX/bin:/usr/bin:/bin"')
        self.script.write_text(text)

    def call(self,*args,extra=None,close_stderr=False):
        env=dict(os.environ)
        env.pop('TABLET_DAEMON_EXPECTED_SERIAL',None)
        if extra: env.update(extra)
        command=['/bin/bash',str(self.script),*args]
        if close_stderr:
            command=['/bin/bash','-c','exec "$@" 2>&-','_',*command]
        return subprocess.run(command,capture_output=True,text=True,env=env,timeout=10)

    def rows(self):
        return [json.loads(line) for line in self.adblog.read_text().splitlines()] if self.adblog.exists() else []

    def remote_calls(self):
        log = self.root/'remote.calls'
        return log.read_text().splitlines() if log.exists() else []

    def pending_record(self, data=b'unconfirmed\n'):
        path = self.state/'start.pending'
        path.write_bytes(data)
        path.chmod(0o600)
        return path


class Wrapper(WrapperFixture):
    def restart_controls(self, *, stopped=False, paused=False):
        prefs = self.app/'shared_prefs'
        prefs.mkdir(mode=0o771, exist_ok=True)
        path = prefs/'private_adb_autostart.xml'
        path.write_text('<map>\n'
                        f'    <boolean name="userStopped" value="{str(stopped).lower()}" />\n'
                        f'    <boolean name="safetyPaused" value="{str(paused).lower()}" />\n</map>\n')
        path.chmod(0o660)

    def test_restart_with_observed_port_reuses_the_guarded_recovery_path(self):
        self.restart_controls()
        keys = self.state/'native-home/.android'
        keys.parent.mkdir(mode=0o700)
        keys.mkdir(mode=0o700)
        for name in ('adbkey', 'adbkey.pub'):
            (keys/name).write_text('existing fixture only\n')
            (keys/name).chmod(0o600)
        cached = self.state/'port'
        cached.write_bytes(b'39990\n'); cached.chmod(0o600)
        for pending in (False, True):
            with self.subTest(pending=pending):
                if pending: self.pending_record()
                result = self.call('restart', '37001')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('recovery confirmed', result.stdout)
                self.assertFalse((self.state/'start.pending').exists())
        self.assertEqual(self.remote_calls(), ['recover', 'publisher ensure'] * 2)
        self.assertEqual(cached.read_bytes(), b'39990\n')
        self.assertFalse(any('keygen' in row['args'] for row in self.rows()))

    def test_restart_noninteractive_detects_only_explicit_authentication_refusal(self):
        self.restart_controls()
        self.assertEqual(self.call('pair', '37002').returncode, 0)
        (self.root/'pair.count').unlink()
        for response, expected in [('failed to connect to 127.0.0.1:37001', 'no authenticated native connection'),
                                   ('failed to authenticate to 127.0.0.1:37001', 'Android rejected the existing Termux key')]:
            with self.subTest(response=response):
                (self.root/'connect.reply').write_text(response+'\n')
                if 'connect to' in response:
                    (self.root/'transport.id').write_text('offline')
                result = self.call('restart', '37001')
                self.assertEqual(result.returncode, 1)
                self.assertIn(expected, result.stderr)
        self.assertFalse((self.root/'pair.count').exists())
        self.assertFalse((self.state/'start.pending').exists())
        self.assertEqual(self.remote_calls(), [])

    def test_restart_pairing_consent_once_and_no_secret_echo(self):
        import errno, pty, select, termios, time
        self.restart_controls()
        self.assertEqual(self.call('pair', '37002').returncode, 0)
        (self.root/'pair.count').unlink()
        installed = self.prefix/'bin/private-adbd'
        installed.write_text('#!/bin/bash\n' + self.script.read_text().split('\n', 1)[1])
        installed.chmod(0o700)

        def interact(steps):
            (self.root/'connect.reply').write_text('failed to authenticate to 127.0.0.1:37001\n')
            master, slave = pty.openpty()
            proc = subprocess.Popen([str(installed), 'reconnect', '37001'], stdin=slave, stdout=slave, stderr=slave)
            os.close(slave)
            seen = bytearray()
            deadline = time.monotonic() + 12
            def read_next():
                if not select.select([master], [], [], max(0, deadline-time.monotonic()))[0]:
                    self.fail(f'no next PTY output: {seen!r}')
                try: data = os.read(master, 4096)
                except OSError as exc:
                    if exc.errno == errno.EIO: return False
                    raise
                seen.extend(data)
                return bool(data)
            try:
                for marker, response in steps:
                    while marker not in seen and read_next(): pass
                    self.assertIn(marker, seen)
                    if marker == b'(hidden):':
                        while termios.tcgetattr(master)[3] & termios.ECHO:
                            self.assertLess(time.monotonic(), deadline)
                            time.sleep(0.01)
                    os.write(master, response+b'\n')
                while read_next(): pass
                return proc.wait(timeout=2), bytes(seen)
            finally:
                os.close(master)
                if proc.poll() is None: proc.kill(); proc.wait(timeout=2)

        rc, output = interact([(b'[y/N]', b'n')])
        self.assertEqual(rc, 1, output)
        self.assertIn(b'Pairing skipped', output)
        self.assertFalse((self.root/'pair.count').exists())
        self.assertFalse((self.state/'start.pending').exists())
        rc, output = interact([(b'[y/N]', b'Y'), (b'main screen:', b'37001'),
                               (b'pairing port:', b'37002'), (b'(hidden):', b'123456')])
        self.assertEqual(rc, 0, output)
        self.assertNotIn(b'123456', output)
        self.assertIn(b'recovery confirmed', output)
        self.assertEqual(len([row for row in self.rows() if 'pair' in row['args']]), 2)
        self.assertEqual(self.remote_calls(), ['recover', 'publisher ensure'])
        self.assertFalse((self.state/'native-auth-rejected').exists())

    def test_reconnect_correlates_fresh_adb_error_then_offers_on_closed_guardian_window(self):
        import time
        self.restart_controls()
        self.assertEqual(self.call('pair', '37002').returncode, 0)
        fixture = ('12-23 17:00:01.094 123 456 E adb : tls_connection.cpp:291 [client]: Post-handshake SSL_peek failed [SSLV3_ALERT_CERTIFICATE_UNKNOWN]\n'
                   '12-23 17:00:01.094 123 456 I adb : transport.cpp:1072 kicking transport 0x01 127.0.0.1:37001\n')
        (self.prefix/'tmp').mkdir(mode=0o700)
        log = self.prefix/'tmp'/f'adb.{os.getuid()}.log'
        log.write_text(fixture); log.chmod(0o640)
        (self.root/'transport.id').write_text('offline')
        prefs = self.app/'shared_prefs/private_adb_autostart.xml'
        boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        future = time.clock_gettime_ns(time.CLOCK_BOOTTIME)//1_000_000 + 200_000
        prefs.write_text(prefs.read_text().replace('</map>', '<string name="phase">bootstrap</string>\n'
            f'<string name="retryBoot">{boot}</string>\n<long name="nextAttemptElapsedMs" value="{future}" />\n'
            '<int name="lastCandidatePort" value="37001" />\n</map>'))
        for new_log, expect_marker in [('', False), (fixture.replace('37001', '37009'), False), (fixture, True)]:
            (self.root/'connect.reply').write_text('failed to connect to 127.0.0.1:37001\n')
            (self.root/'connect.append').write_text(new_log)
            result = self.call('start', '37001', extra={'TABLET_DAEMON_EXPECTED_SERIAL': 'test-serial'})
            self.assertEqual((result.returncode, result.stdout, result.stderr), (1, '', ''))
            self.assertEqual((self.state/'native-auth-rejected').exists(), expect_marker)
        finished = time.clock_gettime_ns(time.CLOCK_BOOTTIME)//1_000_000
        prefs.write_text(prefs.read_text().replace('>bootstrap<', '>discovery_timeout<').replace('</map>',
            f'<long name="phaseElapsedMs" value="{finished}" />\n</map>'))
        lease = prefs.with_name('private_adb_native_lease.xml')
        lease.write_text('<map>\n<boolean name="ownedFlag" value="false" />\n</map>\n'); lease.chmod(0o660)
        result = self.call('reconnect')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn('Android rejected the existing Termux key', result.stderr)
        self.assertEqual(self.remote_calls(), [])

    def test_restart_refuses_invalid_port_stopped_paused_and_missing_keys(self):
        self.restart_controls()
        for value in ('', '0', '65536', '127.0.0.1:37001'):
            result = self.call('restart', value)
            self.assertEqual(result.returncode, 2)
            self.assertIn('connection port', result.stderr)
        for options in ({'stopped': True}, {'paused': True}, {}):
            self.restart_controls(**options)
            result = self.call('restart', '37001')
            self.assertEqual(result.returncode, 2)
            self.assertIn('guardian' if options else 'existing native key', result.stderr)
        self.assertEqual((self.rows(), self.remote_calls()), ([], []))
        self.assertFalse((self.state/'start.pending').exists())

    def test_reconcile_pending_stale_observation_is_silent_without_adb(self):
        pending = self.pending_record()
        self.assertEqual(pending.read_bytes(), b'unconfirmed\n')  # guardian's advisory read
        pending.unlink()  # another confirmed reconciliation won before the call
        # The absent case does not even require the native client or key home.
        (self.prefix/'bin/adb').unlink()
        result = self.call('reconcile-pending', '37001')
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, '', ''))
        self.assertTrue((self.state/'session.lock').exists())
        self.assertFalse(pending.exists())
        self.assertFalse((self.state/'port').exists())
        self.assertFalse((self.state/'native-home').exists())
        self.assertFalse(list(self.state.glob('.start.pending.*')))
        self.assertEqual((self.rows(), self.remote_calls()), ([], []))

    def test_reconcile_pending_requires_explicit_valid_port_and_config(self):
        saved_port = self.state/'port'
        saved_port.write_text('37001\n')
        saved_port.chmod(0o600)
        for args in ((), ('',), ('0',), ('65536',), ('37001;id',), ('127.0.0.1:37001',)):
            with self.subTest(args=args):
                result = self.call('reconcile-pending', *args)
                self.assertEqual((result.returncode, result.stdout), (2, ''))
                self.assertIn('requires one observed native TLS connection port', result.stderr)
        result = self.call('reconcile-pending', '37001', extra={'TABLET_DAEMON_EXPECTED_SERIAL': 'wrong-device'})
        self.assertEqual(result.returncode, 2)
        self.assertIn('app/config identity mismatch', result.stderr)
        self.assertFalse((self.state/'session.lock').exists())
        self.assertEqual((self.rows(), self.remote_calls()), ([], []))

    def test_reconcile_pending_refuses_malformed_or_symlink_latch(self):
        for data in (b'', b'unconfirmed', b'unconfirmed\r\n', b'unconfirmed\nextra', b'uncon\0firmed\n'):
            with self.subTest(data=data):
                pending = self.pending_record(data)
                result = self.call('reconcile-pending', '37001')
                self.assertEqual((result.returncode, result.stdout), (2, ''))
                self.assertIn('unknown pending state', result.stderr)
                self.assertEqual(pending.read_bytes(), data)
        pending.unlink()
        target = self.state/'unrelated'
        for is_dangling in (False, True):
            with self.subTest(is_dangling=is_dangling):
                if not is_dangling:
                    target.write_bytes(b'unconfirmed\n')
                    target.chmod(0o600)
                pending.symlink_to(target)
                result = self.call('reconcile-pending', '37001')
                self.assertEqual((result.returncode, result.stdout), (2, ''))
                self.assertIn('unknown pending state', result.stderr)
                self.assertTrue(pending.is_symlink())
                if not is_dangling:
                    self.assertEqual(target.read_bytes(), b'unconfirmed\n')
                    target.unlink()
                pending.unlink()
        self.assertEqual((self.rows(), self.remote_calls()), ([], []))

    def test_reconcile_pending_observes_latch_only_after_existing_lock(self):
        lock_path = self.state/'session.lock'
        lock_path.touch(mode=0o600)
        pending = self.pending_record(b'malformed\n')
        with lock_path.open('rb') as held:
            subprocess.run(['flock', '-n', str(held.fileno())], check=True, pass_fds=(held.fileno(),))
            result = self.call('reconcile-pending', '37001')
            self.assertEqual((result.returncode, result.stdout), (1, ''))
            self.assertIn('another command is running', result.stderr)
            pending.unlink()  # the current owner clears it before the retry
        result = self.call('reconcile-pending', '37001')
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, '', ''))
        self.assertEqual((self.rows(), self.remote_calls()), ([], []))

    def test_reconcile_pending_never_uses_flock_after_lock_open_failure(self):
        (self.state/'session.lock').touch(mode=0o600)
        tools = self.prefix/'bin'
        stat = tools/'stat'
        if stat.exists():
            stat.rename(tools/'stat.previous')
        stat.write_text('''#!/bin/bash
source_stat=/usr/bin/stat
[[ ! -x ${0%/*}/stat.previous ]] || source_stat=${0%/*}/stat.previous
"$source_stat" "$@" || exit $?
if [[ $3 == */session.lock ]]; then
    # Simulate a path becoming unusable after the wrapper's validation.
    rm -- "$3" && mkdir -- "$3"
fi
''')
        stat.chmod(0o700)
        flock = tools/'flock'
        flock.write_text('#!/bin/bash\ntouch "$HOME/.config/tablet-daemon/flock.called"\n')
        flock.chmod(0o700)
        result = self.call('reconcile-pending', '37001')
        self.assertEqual((result.returncode, result.stdout), (1, ''))
        self.assertIn('cannot open session lock', result.stderr)
        self.assertFalse((self.state/'flock.called').exists())
        self.assertEqual((self.rows(), self.remote_calls()), ([], []))

    def test_reconcile_pending_canonical_uses_same_guard_as_start(self):
        self.assertEqual(self.call('pair', '37002').returncode, 0)
        prior_args = None
        saved_port = self.state/'port'
        for verb in ('start', 'reconcile-pending'):
            with self.subTest(verb=verb):
                self.adblog.unlink()
                (self.root/'remote.calls').unlink(missing_ok=True)
                pending = self.pending_record()
                saved_port.write_text('39001\n')
                saved_port.chmod(0o600)
                result = self.call(verb, '37001', extra={'TABLET_DAEMON_EXPECTED_SERIAL': 'test-serial'})
                self.assertEqual((result.returncode, result.stdout, result.stderr), (0, '', ''))
                self.assertEqual(self.remote_calls(), ['recover', 'publisher ensure'])
                self.assertFalse(pending.exists())
                self.assertEqual(saved_port.read_text(), '37001\n' if verb == 'start' else '39001\n')
                rows = self.rows()
                self.assertTrue(all(not row['fd9'] for row in rows))
                args = [row['args'] for row in rows]
                self.assertFalse(any('keygen' in a or 'pair' in a for a in args))
                if prior_args is None: prior_args = args
                else: self.assertEqual(args, prior_args)

    def test_pair_and_status_never_dispatch_recovery(self):
        self.assertEqual(self.call('pair','37002').returncode,0)
        rows=self.rows(); pair=[row['args'] for row in rows if 'pair' in row['args']]
        self.assertEqual(len(pair),1); self.assertEqual(pair[0][-1],'127.0.0.1:37002')
        self.assertFalse((self.state/'port').exists())
        self.adblog.unlink()
        self.assertEqual(self.call('status','37001').returncode,0)
        self.assertEqual(self.remote_calls(), ['status'])
        self.assertTrue(all(not row['fd9'] for row in self.rows()))
        for port in ('0','65536','-1','37001;id','127.0.0.1:37001'):
            self.assertEqual(self.call('start',port).returncode,2)

    def test_start_verifies_identity_then_single_fixed_mutation(self):
        r=self.call('start','37001',extra={'TABLET_DAEMON_EXPECTED_SERIAL':'test-serial'})
        self.assertEqual(r.returncode,0,r.stdout+r.stderr)
        rows=self.rows(); commands=[row['args'] for row in rows]
        self.assertTrue(any('ro.serialno' in a or 'getprop ro.serialno' in a for a in commands))
        self.assertTrue(any('id -u' in a or '-u' in a for a in commands))
        mutations=[a for a in commands if any('service.sh recover' in v for v in a)]
        self.assertEqual(len(mutations),1)
        self.assertIn('/system/bin/sh /data/local/tmp/private-adbd/service.sh recover && { /system/bin/sh /data/local/tmp/private-adbd/health-publisher.sh ensure ', mutations[0][-1])
        self.assertEqual(self.remote_calls(), ['recover', 'publisher ensure'])
        self.assertTrue(all(a[4:6] == ['-t', '73'] for a in commands if 'shell' in a))
        self.assertTrue(all(not row['fd9'] for row in rows))
        for row in rows:
            self.assertEqual(row['mdns'],'0')
            self.assertTrue(row['keys'].startswith(str(self.state)+'/'))
        self.assertTrue(any('tcp:localhost:5038' in a for a in commands))
        self.assertTrue(all(not any('27184' in v or '5555' in v for v in a) for a in commands))

    def test_environment_cannot_reenable_auto_scan_or_move_key_home(self):
        shim=self.prefix/'bin/adb'
        text=shim.read_text().replace("mdns=os.environ.get('ADB_MDNS_AUTO_CONNECT')", "mdns=os.environ.get('ADB_MDNS_AUTO_CONNECT'),maxport=os.environ.get('ADB_LOCAL_TRANSPORT_MAX_PORT'),android_home=os.environ.get('ANDROID_USER_HOME'),sdk_home=os.environ.get('ANDROID_SDK_HOME')")
        shim.write_text(text)
        r=self.call('start','37001',extra={'ADB_LOCAL_TRANSPORT_MAX_PORT':'65535','ANDROID_USER_HOME':'/hostile','ANDROID_SDK_HOME':'/hostile'})
        self.assertEqual(r.returncode,0,r.stdout+r.stderr)
        for row in self.rows():
            self.assertEqual(row['maxport'],'0')
            self.assertNotEqual(row['android_home'],'/hostile')
            self.assertNotEqual(row['sdk_home'],'/hostile')

    def test_noncanonical_serial_and_identity_mismatch_never_mutate(self):
        path=self.state/'device.serial'
        for raw in [b'',b'test-serial',b'test-serial\nextra',b'test-serial\nextra\n',b'test-serial\0\n',b'test-serial\r\n',b'bad;cmd\n',b'a'*129+b'\n']:
            with self.subTest(raw=raw):
                path.write_bytes(raw)
                self.assertEqual(self.call('start','37001').returncode,2)
                self.assertEqual(self.rows(),[])
        path.write_text('test-serial\n')
        for field,value in [('actual.serial','wrong-device'),('actual.uid','0')]:
            original=(self.root/field).read_text(); (self.root/field).write_text(value+'\n')
            self.assertEqual(self.call('start','37001').returncode,2)
            self.assertEqual(self.remote_calls(), [])
            (self.root/field).write_text(original); self.adblog.unlink()
        self.assertEqual(self.call('start','37001',extra={'TABLET_DAEMON_EXPECTED_SERIAL':'other-device'}).returncode,2)
        self.assertEqual(self.rows(),[])

    def test_ambiguous_dispatch_survives_wrapper_death_then_uses_only_guard(self):
        import time
        delay = self.root/'delay'; delay.touch()
        p=subprocess.Popen(['/bin/bash',str(self.script),'start','37001'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: p.poll() is None and p.kill())
        end=time.monotonic()+5
        while time.monotonic()<end and self.remote_calls() != ['recover']: time.sleep(.02)
        self.assertEqual(self.remote_calls(), ['recover'])
        self.assertIsNone(p.poll(),'wrapper should be awaiting the guarded dispatch')
        p.kill(); p.wait(timeout=3)
        self.assertEqual((self.state/'start.pending').read_bytes(), b'unconfirmed\n')
        with (self.state/'session.lock').open('rb') as lock:
            subprocess.run(['flock','-n',str(lock.fileno())], check=True, pass_fds=(lock.fileno(),))
        time.sleep(1.7)  # fixture's already-dispatched remote command may complete
        delay.unlink()
        r=self.call('ensure','37001')
        self.assertEqual(r.returncode,0,r.stdout+r.stderr)
        self.assertEqual(self.remote_calls(), ['recover', 'publisher ensure', 'recover', 'publisher ensure'])
        self.assertFalse((self.state/'start.pending').exists())
        self.assertFalse(any('service.sh start' in a for row in self.rows() for a in row['args']))
        self.assertEqual(sum('keygen' in row['args'] for row in self.rows()), 1)

    def test_guard_exit_codes_and_legacy_manager_never_fall_back_to_start(self):
        for code, legacy, publisher, expected in ((1, False, 0, 1), (2, False, 0, 2),
                                                   (2, True, 0, 1), (0, False, 2, 1)):
            with self.subTest(code=code, legacy=legacy, publisher=publisher):
                (self.root/'remote.code').write_text(str(code))
                (self.root/'publisher.code').write_text(str(publisher))
                if legacy: (self.root/'legacy').touch()
                else: (self.root/'legacy').unlink(missing_ok=True)
                r=self.call('start','37001'); self.assertEqual(r.returncode,expected,r.stdout+r.stderr)
                self.assertEqual(self.remote_calls(), ['recover', 'publisher ensure'] if code == 0 else ['recover'])
                self.assertEqual((self.state/'start.pending').read_bytes(), b'unconfirmed\n')
                (self.root/'publisher.code').write_text('0')
                self.assertEqual(self.call('reconcile','37001').returncode,0)
                self.assertEqual(self.remote_calls()[-3:], ['status','status','publisher ensure'])
                self.assertFalse((self.state/'start.pending').exists())
                (self.root/'remote.calls').unlink()

    def test_only_exact_marker_plus_explicit_shell_exit_can_complete_or_refuse(self):
        # Provision only through the existing explicit pairing path in this fixture.
        self.assertEqual(self.call('pair','37002').returncode,0)
        complete=b'private-adbd-recover-v1:complete\n'
        refused=b'private-adbd-recover-v1:refused\n'
        for raw, code, expected in ((b'', 2, 1), (refused, 2, 2), (refused, 124, 1),
                                    (refused + b'\0', 2, 1), (refused + b'\n', 2, 1),
                                    (complete, 0, 1), (complete, 124, 1), (complete, 255, 1),
                                    (complete.rstrip(b'\n'), 42, 1), (complete, 42, 0)):
            with self.subTest(raw=raw,code=code):
                (self.root/'client.response').write_bytes(raw)
                (self.root/'client.code').write_text(str(code))
                for verb in ('ensure', 'reconcile-pending'):
                    with self.subTest(verb=verb):
                        pending = self.pending_record()
                        before = pending.stat()
                        result=self.call(verb,'37001')
                        self.assertEqual((result.returncode,result.stdout),(expected,''),result.stderr)
                        if expected:
                            self.assertEqual(pending.read_bytes(), b'unconfirmed\n')
                            self.assertTrue(os.path.samestat(before, pending.stat()))
                        else:
                            self.assertFalse(pending.exists())
        self.assertEqual(self.remote_calls(), [], 'the client-response fixture does not execute a mutation')

    def test_unknown_pending_bytes_block_controls_and_stay_unchanged(self):
        for raw in (b'', b'unconfirmed', b'unconfirmed\r\n', b'unconfirmed\nextra', b'uncon\0firmed\n'):
            with self.subTest(raw=raw):
                pending=self.pending_record(raw)
                for cmd in ('start', 'ensure', 'reconcile'):
                    self.assertEqual(self.call(cmd,'37001').returncode,2)
                self.assertEqual(self.call('enable').returncode,2)
                self.assertIn('pending=unknown',self.call('status','--raw').stdout)
                self.assertEqual(pending.read_bytes(),raw)
                self.assertEqual(self.rows(),[])

    def test_pending_recovery_does_not_provision_a_replacement_key(self):
        pending=self.pending_record()
        self.assertEqual(self.call('ensure','37001').returncode,2)
        self.assertFalse((self.state/'native-home').exists())
        self.assertEqual(pending.read_bytes(),b'unconfirmed\n')
        self.assertEqual(self.rows(),[])

    def test_pending_publication_never_replaces_an_existing_unknown_record(self):
        # Insert a conflicting record just before the wrapper's atomic publish.
        mv=self.prefix/'bin/mv'
        mv.write_text('''#!/bin/bash
src=${@: -2:1}; dest=${@: -1}
cmp -s "$src" <(printf 'unconfirmed\\n') || exit 99
printf 'unexpected\\n' >"$dest"
exec /usr/bin/mv "$@"
''')
        mv.chmod(0o700)
        result=self.call('start','37001')
        self.assertEqual(result.returncode,2,result.stdout+result.stderr)
        self.assertEqual((self.state/'start.pending').read_bytes(),b'unexpected\n')
        self.assertEqual(list(self.state.glob('.start.pending.*')),[])
        self.assertEqual(self.remote_calls(),[])

    def test_recovery_never_falls_back_to_an_unpinned_or_ambiguous_transport(self):
        for response in ('', '0', '73\n74', 'other-device', '73;id'):
            with self.subTest(response=response):
                (self.root/'transport.id').write_text(response)
                self.assertEqual(self.call('start','37001').returncode,1)
                self.assertFalse(any('shell' in row['args'] for row in self.rows()))
                self.assertFalse((self.state/'start.pending').exists())

    def test_recovery_checks_identity_again_in_the_mutating_shell(self):
        self.assertEqual(self.call('pair','37002').returncode,0)
        pending=self.pending_record()
        for field, replacement in (('serial', 'replaced-device\n'), ('uid', '0\n'), ('uid', '2000\n\n')):
            with self.subTest(field=field, replacement=replacement):
                path=self.root/('inline.'+field)
                path.write_text(replacement)
                result=self.call('ensure','37001')
                self.assertEqual(result.returncode,2,result.stdout+result.stderr)
                self.assertEqual(self.remote_calls(),[])
                self.assertEqual(pending.read_bytes(),b'unconfirmed\n')
                path.unlink()

    @staticmethod
    def boot_ms():
        import time
        return getattr(time, 'clock_gettime_ns')(getattr(time, 'CLOCK_BOOTTIME')) // 10_000_000 * 10

    def heartbeat(self, *, state='healthy', boot=None, sample=None):
        if boot is None:
            boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        if sample is None:
            sample = self.boot_ms()
        watch, child = (321, 654) if state == 'healthy' else (0, 0)
        path = self.state/'health.json'
        path.write_text(json.dumps(dict(version=1, boot_id=boot, uptime_ms=sample,
                                        watch_pid=watch, child_pid=child, state=state),
                                   separators=(',', ':')) + '\n')
        path.chmod(0o600)
        return path

    def guardian_state(self, *, phase='healthy', stopped=False, paused=False, sample=None):
        if sample is None:
            sample = self.boot_ms()
        prefs = self.app/'shared_prefs'
        prefs.mkdir(mode=0o771, exist_ok=True)
        path = prefs/'private_adb_autostart.xml'
        path.write_text(f'<?xml version="1.0" encoding="utf-8" standalone="yes" ?>\n<map>\n'
                        f'    <string name="phase">{phase}</string>\n'
                        f'    <boolean name="userStopped" value="{str(stopped).lower()}" />\n'
                        f'    <boolean name="safetyPaused" value="{str(paused).lower()}" />\n'
                        f'    <long name="phaseElapsedMs" value="{sample}" />\n</map>\n')
        path.chmod(0o660)
        return path

    def test_enable_opens_the_existing_confirmation_without_changing_preferences(self):
        import shlex
        prefs = self.guardian_state(phase='safety_paused', paused=True)
        previous = prefs.read_bytes()
        pending = self.pending_record()
        called = self.root/'am.args'
        am = self.prefix/'bin/am'
        am.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > {shlex.quote(str(called))}\n'
                      'echo internal-launcher-output\n')
        am.chmod(0o700)
        result = self.call('enable')
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (0, 'Confirm Enable in Termux to turn on automatic recovery.\n', ''))
        self.assertEqual(called.read_text().splitlines(), ['start', '--user', '0', '-n',
                         'com.termux/.app.TermuxActivity', '-a', 'com.termux.action.PRIVATE_ADB_AUTOSTART_ENABLE'])
        self.assertEqual(prefs.read_bytes(), previous)
        self.assertEqual(pending.read_bytes(), b'unconfirmed\n')
        self.assertEqual(self.rows(), [])

    def test_enable_does_not_treat_saved_healthy_state_as_active_recovery(self):
        import shlex
        self.heartbeat()
        prefs = self.guardian_state(phase='healthy')
        before = prefs.read_bytes()
        called = self.root/'am.args'
        am = self.prefix/'bin/am'
        am.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > {shlex.quote(str(called))}\n')
        am.chmod(0o700)
        result = self.call('enable')
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (0, 'Confirm Enable in Termux to turn on automatic recovery.\n', ''))
        self.assertEqual(called.read_text().splitlines(), ['start', '--user', '0', '-n',
                         'com.termux/.app.TermuxActivity', '-a', 'com.termux.action.PRIVATE_ADB_AUTOSTART_ENABLE'])
        self.assertEqual(prefs.read_bytes(), before)

    def test_disable_verifies_the_stop_flag_without_touching_the_daemon_or_local_health(self):
        import shlex
        healthy = self.heartbeat()
        before = healthy.read_bytes()
        next_prefs = self.root/'stop-prefs.xml'
        self.guardian_state(phase='user_stopped', stopped=True).rename(next_prefs)
        prefs = self.guardian_state()
        called = self.root/'am.args'
        am = self.prefix/'bin/am'
        am.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" >> {shlex.quote(str(called))}\n'
                      f'mv {shlex.quote(str(next_prefs))} {shlex.quote(str(prefs))}\n')
        am.chmod(0o700)
        result = self.call('disable')
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (0, 'Automatic recovery is off. The current Private ADB service was not stopped.\n', ''))
        self.assertIn('value="true"', prefs.read_text())
        again = self.call('disable')
        self.assertEqual((again.returncode, again.stdout, again.stderr), (0, 'Automatic recovery is already off.\n', ''))
        self.assertEqual(called.read_text().splitlines(), ['startservice', '--user', '0', '-n',
                         'com.termux/.app.privateadb.PrivateAdbService', '-a', 'com.termux.action.PRIVATE_ADB_AUTOSTART_STOP'])
        self.assertEqual(healthy.read_bytes(), before)
        self.assertEqual(self.rows(), [])

    def test_reconnect_explains_pause_without_starting_or_enabling_guardian(self):
        import shlex
        self.heartbeat(state='failure')
        prefs = self.guardian_state(phase='safety_paused', paused=True)
        previous = prefs.read_bytes()
        called = self.root/'guardian-called'
        guardian = self.prefix/'bin/am'
        guardian.write_text(f'#!/bin/sh\nprintf called > {shlex.quote(str(called))}\nexit 99\n')
        guardian.chmod(0o700)
        for closed in (False, True):
            with self.subTest(stderr_closed=closed):
                result = self.call('reconnect', close_stderr=closed)
                self.assertEqual((result.returncode, result.stdout), (2, ''))
                self.assertEqual(result.stderr, '' if closed else 'Automatic recovery is paused. Run private-adbd enable and confirm in Termux.\n')
                self.assertFalse(called.exists())
                self.assertEqual(prefs.read_bytes(), previous)
                self.assertEqual(self.rows(), [])

    def test_reconnect_distinguishes_healthy_service_from_paused_recovery(self):
        self.heartbeat()
        self.guardian_state(phase='safety_paused', paused=True)
        result = self.call('reconnect')
        self.assertEqual((result.returncode, result.stderr), (0, ''))
        self.assertEqual(result.stdout, 'Private ADB is already healthy on this phone. Automatic recovery is paused.\n')
        self.assertEqual(self.rows(), [])

    def test_reconnect_does_not_report_success_if_start_is_still_unconfirmed(self):
        import shlex
        next_prefs = self.root/'next-prefs.xml'
        self.guardian_state(phase='safety_paused', paused=True).rename(next_prefs)
        active_prefs = self.guardian_state(phase='discovering')
        next_health = self.root/'next-health.json'
        self.heartbeat().rename(next_health)
        self.heartbeat(state='failure')
        pending = self.state/'start.pending'
        guardian = self.prefix/'bin/am'
        guardian.write_text(f'#!/bin/sh\numask 077\nprintf "unconfirmed\\n" > {shlex.quote(str(pending))}\n'
                            f'mv {shlex.quote(str(next_health))} {shlex.quote(str(self.state / "health.json"))}\n'
                            f'mv {shlex.quote(str(next_prefs))} {shlex.quote(str(active_prefs))}\n')
        guardian.chmod(0o700)
        result = self.call('reconnect')
        self.assertEqual((result.returncode, result.stdout), (2, ''))
        self.assertEqual(result.stderr, 'Automatic recovery is paused. Run private-adbd enable and confirm in Termux.\n')
        self.assertEqual(pending.read_text(), 'unconfirmed\n')
        self.assertEqual(self.rows(), [])

    def test_reconnect_gives_one_wifi_instruction_after_new_guardian_observation(self):
        import shlex
        import sys
        self.heartbeat(state='failure')
        next_prefs = self.root/'next-prefs.xml'
        self.guardian_state(phase='waiting_wifi', sample=0).rename(next_prefs)
        prefs = self.guardian_state(phase='discovering')
        update = ('import sys,time\nfrom pathlib import Path\n'
                  'time.sleep(0.1)\n'
                  'now=time.clock_gettime_ns(time.CLOCK_BOOTTIME)//1_000_000\n'
                  'p=Path(sys.argv[1]); p.write_text(p.read_text().replace(\'PhaseMarker\',str(now))); p.replace(sys.argv[2])')
        next_prefs.write_text(next_prefs.read_text().replace('name="phaseElapsedMs" value="0"', 'name="phaseElapsedMs" value="PhaseMarker"'))
        guardian = self.prefix/'bin/am'
        cmd = shlex.join([sys.executable, '-c', update, str(next_prefs), str(prefs)])
        guardian.write_text(f'#!/bin/sh\nexec {cmd}\n')
        guardian.chmod(0o700)
        result = self.call('reconnect')
        self.assertEqual((result.returncode, result.stdout), (1, ''))
        self.assertEqual(result.stderr, 'Connect this phone to Wi-Fi, then run private-adbd reconnect again.\n')
        self.assertEqual(self.rows(), [])

    def test_reconnect_waits_for_health_when_its_only_request_is_unconfirmed(self):
        import shlex
        self.heartbeat(state='failure')
        healthy = self.heartbeat().read_bytes()
        self.heartbeat(state='failure')
        future = self.root/'next-heartbeat.json'
        future.write_bytes(healthy); future.chmod(0o600)
        log = self.root/'guardian.args'
        guardian = self.prefix/'bin/am'
        guardian.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" >> {shlex.quote(str(log))}\n'
                            f'(sleep 1; mv {shlex.quote(str(future))} {shlex.quote(str(self.state / "health.json"))}) &\n'
                            'exit 124\n')
        guardian.chmod(0o700)
        result = self.call('reconnect')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(log.read_text().splitlines(), ['startservice', '--user', '0', '-n',
                         'com.termux/.app.privateadb.PrivateAdbService'])
        self.assertEqual(result.stdout, 'Private ADB is healthy on this phone.\n')
        self.assertEqual(result.stderr, '')
        self.assertEqual(self.rows(), [])
        self.assertFalse((self.state/'session.lock').exists())

    def test_bare_status_explains_active_backoff_on_this_boot(self):
        self.heartbeat(state='failure')
        prefs = self.guardian_state(phase='candidate_failed')
        boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        base = prefs.read_text()
        prefs.write_text(base.replace('</map>', f'    <string name="retryBoot">{boot}</string>\n'
                                      f'    <long name="nextAttemptElapsedMs" value="{self.boot_ms()+195_000}" />\n</map>'))
        lease = prefs.with_name('private_adb_native_lease.xml')
        for owned in ('true', 'false'):
            with self.subTest(owned=owned):
                lease.write_text(f'<map>\n    <boolean name="ownedFlag" value="{owned}" />\n</map>\n')
                lease.chmod(0o660)
                result = self.call('status')
                self.assertEqual((result.returncode, result.stderr), (1, ''))
                if owned == 'true':
                    self.assertNotIn('waiting to retry', result.stdout)
                else:
                    self.assertRegex(result.stdout, r'waiting to retry\. Check again in about 19[0-5] seconds\.\n$')
        self.assertEqual(self.rows(), [])

    def test_bare_status_reads_only_local_heartbeat_and_pending(self):
        sample = self.heartbeat()
        pending = self.state/'start.pending'
        pending.write_text('unconfirmed\n')
        pending.chmod(0o600)
        port = self.state/'port'
        port.write_text('37001\n')
        port.chmod(0o600)
        result = self.call('status')
        self.assertEqual(self.rows(), [], 'bare status must not enter the native ADB path')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, 'Private ADB is healthy on this phone. The last start is unconfirmed.\n')
        raw = self.call('status','--raw')
        self.assertEqual((raw.returncode, raw.stdout), (0, 'health=healthy pending=yes (heartbeat snapshot)\n'))
        self.assertEqual(self.rows(), [])
        self.assertFalse((self.state/'session.lock').exists())
        self.assertFalse((self.state/'native-home').exists())
        self.assertEqual(port.read_text(), '37001\n')
        self.assertEqual(pending.read_text(), 'unconfirmed\n')
        self.assertTrue(sample.exists())

    def test_bare_status_rejects_wrong_boot_old_future_and_malformed_samples(self):
        now = self.boot_ms()
        for label, boot, sample, expected in (
                ('wrong boot', '00000000-0000-0000-0000-000000000000', None, 'stale'),
                ('old', None, now-46000, 'stale'),
                ('future', None, now+60000, 'unavailable'),
                ('malformed', None, None, 'unavailable')):
            with self.subTest(label=label):
                if label == 'old' and now < 46000:
                    self.skipTest('Linux fixture boot is too recent for a 46-second-old sample')
                path = self.heartbeat(boot=boot, sample=sample)
                if label == 'malformed':
                    path.write_bytes(path.read_bytes().replace(b'healthy', b'heal\0thy'))
                result = self.call('status','--raw')
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(f'health={expected} pending=no', result.stdout)
                self.assertEqual(self.rows(), [])

    def test_reconnect_is_idempotent_when_healthy_unless_pending_needs_guardian(self):
        import shlex
        self.heartbeat()
        result = self.call('reconnect')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((result.stdout, result.stderr), ('Private ADB is already healthy on this phone.\n', ''))
        pending = self.pending_record()
        guardian = self.prefix/'bin/am'
        guardian.write_text(f'#!/bin/sh\nrm {shlex.quote(str(pending))}\n')
        guardian.chmod(0o700)
        result = self.call('reconnect')
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (0, 'Private ADB is healthy on this phone.\n', ''))
        self.assertFalse(pending.exists())
        self.assertEqual(self.rows(), [], 'reconnect requests the guardian, not the native channel')



class TabletWrapper(WrapperFixture):
    profile = 'tablet'

    def controls(self, *, stopped=False, paused=False):
        prefs = self.app/'shared_prefs'
        prefs.mkdir(mode=0o771, exist_ok=True)
        path = prefs/'private_adb_autostart.xml'
        path.write_text('<?xml version="1.0" encoding="utf-8" standalone="yes" ?>\n<map>\n'
                        '    <string name="phase">bootstrap</string>\n'
                        '    <int name="lastCandidatePort" value="37001" />\n'
                        '    <long name="phaseElapsedMs" value="1810" />\n'
                        f'    <boolean name="userStopped" value="{str(stopped).lower()}" />\n'
                        f'    <boolean name="safetyPaused" value="{str(paused).lower()}" />\n</map>\n')
        path.chmod(0o660)
        return path

    def test_round_trip_over_fixed_native_authority_and_inline_core(self):
        self.controls()
        saved = self.state/'port'
        saved.write_bytes(b'39990\n'); saved.chmod(0o600)
        pending = self.pending_record()
        result = self.call('reconcile-pending', '37001', extra={
            'build_profile': 'phone', 'build_serial': 'other', 'SERVICE': '/foreign/service.sh',
            'ADB_SERVER_SOCKET': 'tcp:foreign:5038', 'HOME': '/foreign',
            'ADB_VENDOR_KEYS': '/foreign/key', 'ANDROID_USER_HOME': '/foreign',
            'TABLET_DAEMON_EXPECTED_SERIAL': 'test-serial',
        })
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, '', ''))
        self.assertFalse(pending.exists())
        self.assertEqual(saved.read_bytes(), b'39990\n')
        self.assertEqual(self.remote_calls(), ['recover'])
        mutation = [row['args'][-1] for row in self.rows() if 'service.sh recover' in row['args'][-1]]
        self.assertEqual(len(mutation), 1)
        self.assertIn('/system/bin/sh /data/local/tmp/hermes-private-adb/service.sh recover', mutation[0])
        self.assertNotIn('health-publisher.sh', mutation[0])
        self.assertFalse((self.state/'native-home').exists())
        self.assertEqual(self.rows()[0]['args'], ['-L', 'tcp:localhost:5037', 'start-server'])
        for row in self.rows():
            self.assertFalse(row['fd9'])
            self.assertEqual(Path(row['home']).resolve(), self.home)
            self.assertIsNone(row['keys'])
        self.assertTrue(all(row['args'][:4] == ['-H', 'localhost', '-P', '5037'] for row in self.rows()[1:]))

    def test_tablet_never_generates_a_missing_key_even_for_explicit_pair(self):
        self.controls()
        (self.home/'.android/adbkey').unlink()
        for verb in ('start', 'pair', 'status'):
            with self.subTest(verb=verb):
                self.assertEqual(self.call(verb, '37001').returncode, 2)
        self.assertEqual(self.rows(), [])

    def test_start_requires_observed_port_before_adb(self):
        self.controls()
        saved = self.state/'port'
        saved.write_bytes(b'37001\n'); saved.chmod(0o600)
        for args in ((), ('',), ('65536',)):
            with self.subTest(args=args):
                self.assertEqual(self.call('start', *args).returncode, 2)
        self.assertFalse((self.state/'session.lock').exists())
        self.assertEqual(self.rows(), [])

    def test_malformed_guardian_controls_never_allow_recovery(self):
        prefs = self.controls()
        pending = self.pending_record()
        valid = prefs.read_bytes()
        for damaged in (valid.replace(b'</map>\n', b'    <unclosed>\n</map>\n'),
                        valid.replace(b'</map>\n', b'</map>\n<extra />\n')):
            prefs.write_bytes(damaged)
            result = self.call('reconcile-pending', '37001')
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(pending.read_bytes(), b'unconfirmed\n')
        self.assertEqual(self.rows(), [])

    def test_idle_pending_checks_under_lock_and_ignores_saved_port(self):
        (self.prefix/'bin/adb').unlink()
        lock_path = self.state/'session.lock'
        lock_path.touch(mode=0o600)
        pending = self.pending_record(b'noncanonical\n')
        (self.state/'port').mkdir()
        with lock_path.open('rb') as held:
            subprocess.run(['flock', '-n', str(held.fileno())], check=True, pass_fds=(held.fileno(),))
            self.assertEqual(self.call('reconcile-pending', '37001').returncode, 1)
        self.assertEqual(self.call('reconcile-pending', '37001').returncode, 2)
        pending.unlink()
        result = self.call('reconcile-pending', '37001')
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, '', ''))
        self.assertEqual(self.rows(), [])

    def test_running_guard_preserves_replaced_latch_even_with_exact_ack(self):
        self.controls()
        pending = self.pending_record()
        service = self.root/'service.sh'
        script = service.read_text()
        service.write_text('cp -p "$FIXTURE_LATCH" "$FIXTURE_LATCH.new" && '
                           'mv -f "$FIXTURE_LATCH.new" "$FIXTURE_LATCH" || exit 99\n'+script)
        before = pending.stat()
        result = self.call('reconcile-pending', '37001', extra={'FIXTURE_LATCH': str(pending)})
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(self.remote_calls(), ['recover'])
        self.assertEqual(pending.read_bytes(), b'unconfirmed\n')
        self.assertFalse(os.path.samestat(before, pending.stat()))

    def test_same_shell_wrong_identity_retains_pending(self):
        self.controls()
        pending = self.pending_record()
        (self.root/'inline.uid').write_bytes(b'2000\n\n')
        self.assertEqual(self.call('reconcile-pending', '37001').returncode, 2)
        self.assertEqual(self.remote_calls(), [])
        self.assertEqual(pending.read_bytes(), b'unconfirmed\n')

    def test_recent_stopped_snapshot_and_paused_guardian_do_not_open_native_adb(self):
        import time
        self.controls(paused=True)
        data = dict(version=1, boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                    uptime_ms=time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 10_000_000 * 10,
                    watch_pid=321, child_pid=0, state='stopped')
        snapshot = self.state/'health.json'
        snapshot.write_text(json.dumps(data, separators=(',', ':'))+'\n'); snapshot.chmod(0o600)
        result = self.call('status', '--raw')
        self.assertEqual((result.returncode, result.stdout), (1, 'health=failed pending=no (heartbeat snapshot)\n'))
        result = self.call('status')
        self.assertEqual(result.returncode, 1)
        self.assertIn('Automatic recovery is paused.', result.stdout)
        self.assertEqual(self.call('reconnect').returncode, 2)
        self.assertFalse((self.state/'session.lock').exists())
        self.assertEqual(self.rows(), [])


if __name__ == '__main__': unittest.main(verbosity=2)
