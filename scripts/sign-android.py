#!/usr/bin/env python3
"""Sign the verified F-Droid release and pin the final APK to the ntfy certificate."""
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def run(*args):
    return subprocess.check_output(args, text=True)


def main():
    os.umask(0o077)
    material = json.loads(os.environ.pop("ANDROID_SIGNING"))
    tools = Path(os.environ["ANDROID_HOME"]) / "build-tools" / "36.0.0"
    unsigned = Path(sys.argv[1])
    expected = Path("android-certificate.sha256").read_text().strip()
    if not re.fullmatch("[a-f0-9]{64}", expected):
        raise SystemExit("Invalid signing certificate pin")
    tag = json.loads(Path("sources.lock.json").read_text())["android"]["tag"]
    if not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        raise SystemExit("Invalid Android release tag")
    output = Path("dist") / f"ntfy-android-fdroid-{tag}.apk.cms"
    output.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as temp:
        folder = Path(temp)
        store, password = folder / "release.p12", folder / "password"
        store.write_bytes(base64.b64decode(material["keystore"], validate=True))
        password.write_text(material["password"] + "\n")
        signed = folder / "signed.apk"
        run(tools / "apksigner", "sign", "--ks", store, "--ks-type", "PKCS12",
            "--ks-key-alias", "ntfy", "--ks-pass", f"file:{password}",
            "--v4-signing-enabled", "false", "--out", signed, unsigned)
        result = run(tools / "apksigner", "verify", "--verbose", "--print-certs", signed)
        certs = re.findall(r"^Signer #\d+ certificate SHA-256 digest: ([a-f0-9]+)$", result, re.M)
        if certs != [expected] or "Verified using v2 scheme (APK Signature Scheme v2): true" not in result:
            raise SystemExit("Unexpected release certificate or missing APK v2 signature")
        run(tools / "zipalign", "-c", "-P", "16", "4", signed)
        run(sys.executable, "scripts/verify-android.py", "--aapt2", tools / "aapt2",
            "--policy", "source/app/src/main/assets/ntfy-kv.json", signed)
        badging = run(tools / "aapt2", "dump", "badging", signed)
        if f"versionName='{tag[1:]}'" not in badging.splitlines()[0]:
            raise SystemExit("Unexpected Android version")
        run("openssl", "cms", "-encrypt", "-binary", "-aes-256-gcm", "-outform", "DER",
            "-in", signed, "-out", output, "-recip", "android-recipient.pem",
            "-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256")
    print(f"Verified {output.name} signed by SHA-256 {expected}")


if __name__ == "__main__":
    main()
