#!/usr/bin/env python3
"""Build a scoped probe without executing Keychain operations."""
import difflib
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
# Pin the reviewed writer, not merely replacement anchors.
EXPECTED_NATIVE_SHA256 = "ab0f7e6d187da224309fa0bae4c342cc9315758f936fda25feb68f91a10b08e5"


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise SystemExit("Backend changed; review isolation anchors")
    return source.replace(old, new, 1)


def scoped_source(source):
    if hashlib.sha256(source.encode()).hexdigest() != EXPECTED_NATIVE_SHA256:
        raise SystemExit("Native writer changed; review the complete source before updating its pinned hash")
    source = replace_once(source, 'static OSStatus saveToken(const char *account, const void *bytes, long length) {', '''static OSStatus saveToken(const char *path, const char *account, const void *bytes, long length) {
 SecKeychainRef isolated = NULL;
 OSStatus opened = SecKeychainOpen(path, &isolated);
 if (opened != errSecSuccess) return opened;
 const void *keychains[] = {isolated};
 CFArrayRef search = CFArrayCreate(NULL, keychains, 1, &kCFTypeArrayCallBacks);
 if (!search) { CFRelease(isolated); return errSecAllocate; }''')
    source = replace_once(source, 'if (!a) return errSecParam;', 'if (!a) { CFRelease(search); CFRelease(isolated); return errSecParam; }')
    source = replace_once(source, ' OSStatus status = SecItemUpdate(query, update);', ''' CFDictionarySetValue(query, kSecMatchSearchList, search);
 OSStatus status = SecItemUpdate(query, update);''')
    source = replace_once(source, '  CFDictionarySetValue(query, kSecValueData, data);', '''  CFDictionaryRemoveValue(query, kSecMatchSearchList);
  CFDictionarySetValue(query, kSecUseKeychain, isolated);
  CFDictionarySetValue(query, kSecValueData, data);''')
    source = replace_once(source, ' CFRelease(update); CFRelease(data); CFRelease(query); CFRelease(a);', ' CFRelease(update); CFRelease(data); CFRelease(query); CFRelease(a);\n CFRelease(search); CFRelease(isolated);')
    source = replace_once(source, 'func saveNative(account string, encoded []byte) error {', '''func saveNative(account string, encoded []byte) error {
 return saveNativeAt(isolatedPath, account, encoded)
}

func saveNativeAt(path, account string, encoded []byte) error {''')
    source = replace_once(source, '\ta := C.CString(account)', ''' if err := authorizeNative(path); err != nil { return err }
 p := C.CString(path)
 defer C.free(unsafe.Pointer(p))
 a := C.CString(account)''')
    return replace_once(source, 'C.saveToken(a,', 'C.saveToken(p, a,')


def source_commit(root):
    # A source-only bundle has no Git metadata or runtime files.
    record = root / "SOURCE_COMMIT"
    if record.is_file():
        value = record.read_text().strip()
        if len(value) != 40 or any(c not in "0123456789abcdef" for c in value):
            raise SystemExit("Invalid bundled source commit")
        return value
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()


def prepare(root=ROOT):
    if sys.platform != "darwin":
        raise SystemExit("Preparation requires macOS and CGO")
    original = (root / "internal/keychain/save_darwin.go").read_text()
    source = scoped_source(original)
    stage = Path(tempfile.mkdtemp(prefix="myminivault-keychain-", dir="/tmp"))
    inputs = {}
    for name in ("keychain.go", "keychain_test.go", "save_darwin_test.go"):
        data = (root / "internal/keychain" / name).read_bytes()
        inputs["internal/keychain/" + name] = hashlib.sha256(data).hexdigest()
        (stage / name).write_bytes(data)
    for template, name in (("probe_test.go.in", "probe_test.go"), ("native_support.go.in", "native_support.go"), ("run.py", "run.py")):
        data = (root / "tools/keychain-isolated" / template).read_bytes()
        inputs["tools/keychain-isolated/" + template] = hashlib.sha256(data).hexdigest()
        (stage / name).write_bytes(data)
    (stage / "native-scope.patch").write_text("".join(difflib.unified_diff(original.splitlines(True), source.splitlines(True), fromfile="production/save_darwin.go", tofile="isolated/save_darwin.go")))
    (stage / "go.mod").write_text("module isolated-keychain-probe\n\ngo 1.27.0\n")
    (stage / "save_darwin.go").write_text(source)
    scope = {"isolatedPath": "sandbox.keychain-db", "decoyPath": "decoy.keychain-db", "missingPath": "missing.keychain-db"}
    (stage / "scope.go").write_text("package keychain\n" + "".join("const " + key + " = " + json.dumps(str(stage / value)) + "\n" for key, value in scope.items()))
    env = os.environ | {"CGO_ENABLED": "1", "PWD": str(stage), "GOWORK": "off", "GOCACHE": str(stage / "gocache")}
    subprocess.run(["gofmt", "-w", str(stage)], check=True)
    for binary, identity in (("probe.test", "primary"), ("acl-helper.test", "distinct-acl-helper")):
        subprocess.run(["go", "test", "-c", "-ldflags=-X isolated-keychain-probe.helperIdentity=" + identity, "-o", binary, "."], cwd=stage, check=True, env=env)
        subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", "--identifier", "org.myminivault.probe." + identity, str(stage / binary)], check=True)
    manifest = {"go_version": subprocess.check_output(["go", "version"], text=True).strip(),
                "sdk_version": subprocess.check_output(["xcrun", "--show-sdk-version"], text=True).strip(),
                "source_commit": source_commit(root),
                "native_source_sha256": EXPECTED_NATIVE_SHA256, "inputs": inputs, "scope": scope, "live_run": False}
    manifest["artifacts"] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in stage.iterdir() if p.is_file() and p.name != "manifest.json"}
    (stage / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(stage)
    return stage


if __name__ == "__main__":
    prepare()
