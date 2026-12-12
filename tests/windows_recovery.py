import shutil,sys,tempfile,subprocess
from pathlib import Path
with tempfile.TemporaryDirectory() as td:
    root = Path(td)
    exe = root / 'AvenRoute.exe'
    shutil.copyfile(sys.argv[1],exe)
    journal = root / 'tun-routes.json'
    def recover(force,ok):
        run = subprocess.run([exe,'--recover-tun']+(['--force'] if force else []),
                             capture_output=True,timeout=10,encoding='utf8')
        print(run.returncode,run.stdout.strip())
        assert (run.returncode == 0) == ok
        assert len(run.stdout.splitlines()) == 1
        if ok:
            assert run.stdout.strip() == 'TUN-RECOVERED 0'
        else:
            assert run.stdout.startswith('TUN-RECOVERED-FAILED ')
    recover(False,True)
    journal.write_text('{')
    recover(False,False)
    assert journal.read_text()=='{'
    recover(True,True)
    assert not journal.exists() and next(root.glob('tun-routes.corrupt-*')).read_text()=='{'
    recover(False,True)
