import subprocess
def test_observer_help():
    r = subprocess.run(["python3","-m","domain_chip_self_observer.cli","-h"], capture_output=True, timeout=5)
    assert r.returncode in (0,2)
