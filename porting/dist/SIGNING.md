# Signing and verifying this release bundle

All artifacts in this directory (kpimg-x86, kpimg-x86_64, kpimg-x86_32, kptools-*, kpuser.zip, kpms/*.kpm)
are shipped **UNSIGNED**. MANIFEST.txt records each file's size and SHA-256 so you
can verify integrity, but it is not itself signed. To get authenticity, sign the
manifest (or the files) yourself with a key only you control.

## 1. Verify integrity against MANIFEST.txt (no signature needed)

    cd <this dir>
    sha256sum -c <(awk 'NR>7 && NF==3 {print $3"  "$1}' MANIFEST.txt)

Every line must report `OK`. A mismatch means the file is corrupt or tampered.

## 2. Sign with minisign (recommended, small and auditable)

    # one-time: create a key pair (store the password in a password manager)
    minisign -G -p minisign.pub -s minisign.key

    # sign the manifest (covers every file via its sha256)
    minisign -S -s minisign.key -m MANIFEST.txt -x MANIFEST.txt.minisig

    # verify on any machine with the public key
    minisign -V -p minisign.pub -m MANIFEST.txt -x MANIFEST.txt.minisig

    # or sign each artifact directly
    for f in kpimg-x86 kpimg-x86_64 kpimg-x86_32 kptools-linux-x86_64 kptools-x86port kpms/*.kpm; do
        minisign -S -s minisign.key -m "$f" -x "$f.minisig"
    done

## 3. Sign with GnuPG

    # sign the manifest
    gpg --detach-sign --armor -o MANIFEST.txt.asc MANIFEST.txt

    # verify (needs the signer's public key imported first)
    gpg --verify MANIFEST.txt.asc MANIFEST.txt

    # then re-check file integrity against the verified manifest
    sha256sum -c <(awk 'NR>7 && NF==3 {print $3"  "$1}' MANIFEST.txt)

    # or sign files individually
    for f in kpimg-x86 kpimg-x86_64 kpimg-x86_32 kptools-linux-x86_64 kptools-x86port kpms/*.kpm; do
        gpg --detach-sign --armor -o "$f.asc" "$f"
    done

## 4. Distribute

Ship the bundle together with MANIFEST.txt plus MANIFEST.txt.minisig (or
MANIFEST.txt.asc) and your public key (minisign.pub / exported gpg key).
Recipients verify the signature on the manifest first, then the sha256 of
every file against it. Until you do this, treat the artifacts as unsigned
build output: integrity-checkable via MANIFEST.txt, but not authenticated.
