#!/usr/bin/env python3
"""Run only from the dedicated GUI account; retain results and always try cleanup."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import pwd
import signal
import subprocess


def check_stage(stage):
    account = pwd.getpwuid(os.getuid())
    if account.pw_name != "myminivault-test" or os.getuid() == 0 or os.getuid() != os.geteuid():
        raise SystemExit("Requires the unprivileged dedicated myminivault-test macOS GUI account")
    if Path("/dev/console").stat().st_uid != os.getuid():
        raise SystemExit("The dedicated account must own the active graphical session")
    if stage.parent != Path("/private/tmp") or not stage.name.startswith("myminivault-keychain-"):
        raise SystemExit("Unexpected stage location")
    st = stage.lstat()
    if st.st_uid != os.getuid() or st.st_mode & 0o777 != 0o700:
        raise SystemExit("Stage must be private and owned by the dedicated account")
    manifest = json.loads((stage / "manifest.json").read_text())
    for name, digest in manifest["artifacts"].items():
        path = stage / name
        if Path(name).name != name or path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise SystemExit("Staged artifact changed: " + name)
    for name in ("sandbox.keychain-db", "decoy.keychain-db", "missing.keychain-db"):
        path = stage / name
        if path.is_symlink():
            raise SystemExit("Refusing symlink Keychain")
    return account


def execute(stage, env, test, log, timeout):
    with log.open("x") as output:
        process = subprocess.Popen([str(stage / "probe.test"), "-test.run=^" + test + "$", "-test.v", "-test.timeout=" + str(timeout-5) + "s"], cwd=stage, env=env, stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            return process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            return 124
        finally:
            # Terminate any lingering children in this probe's own group before
            # recovery. Never signal an unrelated process or securityd.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--phase", choices=("automatic", "prompts", "cleanup"), required=True)
    args = parser.parse_args()
    stage = Path(__file__).resolve().parent
    account = check_stage(stage)
    runtime = stage / "runtime"
    runtime.mkdir(mode=0o700, exist_ok=True)
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": account.pw_dir, "TMPDIR": str(runtime), "MYMINIVAULT_HOME": str(runtime), "MYMINIVAULT_LIVE_KEYCHAIN_TEST": "dedicated-account-only"}
    if args.phase == "prompts":
        env["MYMINIVAULT_KEYCHAIN_PROMPTS"] = "manual"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    test = {"automatic": "TestIsolatedNative", "prompts": "TestIsolatedNativePrompts", "cleanup": "TestProbeRecovery"}[args.phase]
    result = {"phase": args.phase, "started_utc": stamp, "live_run": True, "macos": subprocess.check_output(["/usr/bin/sw_vers", "-productVersion"], text=True).strip(), "macos_build": subprocess.check_output(["/usr/bin/sw_vers", "-buildVersion"], text=True).strip(), "architecture": os.uname().machine}
    log = stage / (stamp + "-" + args.phase + ".log")
    cleanup_log = stage / (stamp + "-recovery.log")
    try:
        result["exit_code"] = execute(stage, env, test, log, 600 if args.phase == "prompts" else 180)
    finally:
        result["cleanup_exit_code"] = execute(stage, env, "TestProbeRecovery", cleanup_log, 60)
        result["remaining_keychain_files"] = [p.name for p in stage.iterdir() if p.name.startswith(("sandbox.keychain", "decoy.keychain", "missing.keychain"))]
        result["logs"] = [log.name, cleanup_log.name]
        (stage / (stamp + "-result.json")).write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result, indent=2))
    raise SystemExit(0 if result.get("exit_code") == 0 and result["cleanup_exit_code"] == 0 and not result["remaining_keychain_files"] else 1)


if __name__ == "__main__":
    main()
