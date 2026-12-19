"""Pustaka fungsi UAS KID - Kelompok 6."""
import hashlib
from pathlib import Path

# ---------- SETUP ----------
GROUP = "Group_6"
FOLDER = Path("final_project")
TEST_FILES = [
    FOLDER / "surat_keterangan.txt",
    FOLDER / "scores.csv",
    FOLDER / "transkrip.pdf",
]


# ---------- PART A: SHA-256 ----------
def fingerprint(path):
    """Sidik jari SHA-256 sebuah file (64 karakter hex)."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def save_hash(path):
    """Simpan hash file ke berkas path + '.sha256'."""
    Path(str(path) + ".sha256").write_text(fingerprint(path))


def check_hash(path):
    """True jika hash tersimpan sama dengan hash file sekarang."""
    tersimpan = Path(str(path) + ".sha256").read_text().strip()
    return tersimpan == fingerprint(path)

# ---------- PART B: AES-GCM ----------
import os
import shutil
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_FILE = Path("aes.key")   # kunci AES, JANGAN diunggah (ada di .gitignore)
TMP = Path("attack_tmp")     # folder salinan untuk simulasi serangan


def load_or_create_aes_key():
    """Ambil kunci AES-256 dari aes.key, atau buat baru jika belum ada."""
    if KEY_FILE.exists():
        return KEY_FILE.read_bytes()
    key = AESGCM.generate_key(bit_length=256)
    KEY_FILE.write_bytes(key)
    return key


def encrypt_file(path, aes_key):
    """Enkripsi file, simpan sebagai path + '.enc' (format: nonce 12 byte + ciphertext)."""
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, Path(path).read_bytes(), None)
    out = Path(str(path) + ".enc")
    out.write_bytes(nonce + ciphertext)
    return out


def decrypt_file(enc_path, aes_key):
    """Dekripsi file .enc dan kembalikan isinya (bytes). Gagal jika data diubah."""
    data = Path(enc_path).read_bytes()
    return AESGCM(aes_key).decrypt(data[:12], data[12:], None)


def skenario_1(path, aes_key):
    """Skenario 1: membaca file terenkripsi tanpa kunci."""
    asli = Path(path).read_bytes()
    enc = Path(str(path) + ".enc").read_bytes()
    return {
        "asli_16_byte_hex": asli[:16].hex(),
        "enc_16_byte_hex": enc[:16].hex(),
        "isi_asli_terbaca_di_enc": asli[:16] in enc,
    }


def skenario_2(path, aes_key):
    """Skenario 2: mengubah 1 byte pada SALINAN file terenkripsi."""
    TMP.mkdir(exist_ok=True)
    salinan = TMP / "s2_copy.enc"
    shutil.copy(str(path) + ".enc", salinan)
    data = bytearray(salinan.read_bytes())
    data[20] ^= 0x01
    salinan.write_bytes(bytes(data))
    try:
        decrypt_file(salinan, aes_key)
        return "BAHAYA: dekripsi berhasil padahal data diubah"
    except InvalidTag:
        return "Dekripsi GAGAL (InvalidTag): modifikasi 1 byte terdeteksi"

# ---------- PART C: Ed25519 ----------
import getpass
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

PRIVATE_PATH = Path("private_key.pem")          # RAHASIA, tidak diunggah
PUBLIC_PATH = Path(f"public_key_{GROUP}.pem")   # public key, diunggah ke GitHub


def ask_password(confirm=False):
    """Minta password lewat terminal (tidak ditulis di kode)."""
    pw = getpass.getpass("Password kunci kelompok: ")
    if confirm and pw != getpass.getpass("Ulangi password: "):
        raise ValueError("Password tidak sama")
    return pw.encode()


def generate_keypair(password):
    """Buat pasangan kunci Ed25519. Private key disimpan terenkripsi password."""
    priv = Ed25519PrivateKey.generate()
    PRIVATE_PATH.write_bytes(priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password)))
    PUBLIC_PATH.write_bytes(priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo))


def load_private_key(password):
    return serialization.load_pem_private_key(
        PRIVATE_PATH.read_bytes(), password=password)


def sign_file(path, private_key):
    """Tanda tangani file, simpan tanda tangan di path + '.sig'."""
    sig = private_key.sign(Path(path).read_bytes())
    out = Path(str(path) + ".sig")
    out.write_bytes(sig)
    return out

# ---------- PART D: VERIFIER & SKENARIO 3, 4, 5 ----------
from cryptography.exceptions import InvalidSignature


def verify(document_path, sig_path, public_key_path):
    """Verifier: hanya memakai PUBLIC key. Hasil: {'valid': bool, 'reason': str}."""
    try:
        pub_key = serialization.load_pem_public_key(Path(public_key_path).read_bytes())
        doc_bytes = Path(document_path).read_bytes()
        sig_bytes = Path(sig_path).read_bytes()
    except FileNotFoundError as e:
        return {"valid": False, "reason": f"berkas tidak ditemukan: {e.filename}"}
    try:
        pub_key.verify(sig_bytes, doc_bytes)
        return {"valid": True, "reason": "tanda tangan cocok dengan isi dokumen dan public key"}
    except InvalidSignature:
        return {"valid": False, "reason": "tanda tangan tidak cocok (isi diubah atau bukan kunci penanda tangan)"}


def skenario_3(path):
    """Skenario 3: mengubah dokumen yang sudah ditandatangani (pada salinan)."""
    TMP.mkdir(exist_ok=True)
    salinan = TMP / ("s3_" + Path(path).name)
    salinan.write_bytes(Path(path).read_bytes() + b" [DIUBAH]")
    return verify(salinan, str(path) + ".sig", PUBLIC_PATH)


def skenario_4():
    """Skenario 4: dokumen palsu ditandatangani kunci penyerang, dicek dengan public key asli."""
    TMP.mkdir(exist_ok=True)
    palsu = TMP / "s4_palsu.txt"
    palsu.write_text("Dokumen palsu atas nama kelompok lain\n")
    attacker_priv = Ed25519PrivateKey.generate()
    sig = TMP / "s4_palsu.txt.sig"
    sig.write_bytes(attacker_priv.sign(palsu.read_bytes()))
    return verify(palsu, sig, PUBLIC_PATH)


def skenario_5():
    """Skenario 5: ubah scores.csv lalu hitung ulang hash. Hash-only tertipu, tanda tangan tidak."""
    TMP.mkdir(exist_ok=True)
    asli = FOLDER / "scores.csv"
    salinan = TMP / "s5_scores.csv"
    shutil.copy(asli, salinan)
    shutil.copy(str(asli) + ".sig", str(salinan) + ".sig")
    save_hash(salinan)                                   # hash dokumen asli
    salinan.write_bytes(salinan.read_bytes().replace(b"60,70", b"100,100"))  # nilai diubah
    save_hash(salinan)                                   # penyerang hitung ulang hash
    return {
        "hash_check": check_hash(salinan),
        "signature": verify(salinan, str(salinan) + ".sig", PUBLIC_PATH),
    }

# ---------- PART E: DOCUMENT PACKAGE (Encrypt-then-Sign) ----------
import base64
import json


def send_package(document_path, aes_key, private_key):
    """Enkripsi dokumen (AES-GCM), lalu tanda tangani (nonce + ciphertext). Hasil: file .pkg."""
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, Path(document_path).read_bytes(), None)
    signature = private_key.sign(nonce + ciphertext)
    paket = {
        "filename": Path(document_path).name,
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "signature": base64.b64encode(signature).decode(),
    }
    out = Path(str(document_path) + ".pkg")
    out.write_text(json.dumps(paket, indent=2))
    return out


def open_package(package_path, aes_key, public_key_path):
    """Verifikasi tanda tangan DULU, baru dekripsi. Tolak dengan alasan jelas jika gagal."""
    try:
        paket = json.loads(Path(package_path).read_text())
        nonce = base64.b64decode(paket["nonce"])
        ciphertext = base64.b64decode(paket["ciphertext"])
        signature = base64.b64decode(paket["signature"])
    except (ValueError, KeyError, FileNotFoundError):
        return {"ok": False, "reason": "DITOLAK: format paket rusak atau tidak ditemukan"}
    pub_key = serialization.load_pem_public_key(Path(public_key_path).read_bytes())
    try:
        pub_key.verify(signature, nonce + ciphertext)
    except InvalidSignature:
        return {"ok": False,
                "reason": "DITOLAK: tanda tangan tidak valid (paket diubah atau bukan dari pengirim sah)"}
    try:
        isi = AESGCM(aes_key).decrypt(nonce, ciphertext, None)
    except InvalidTag:
        return {"ok": False, "reason": "DITOLAK: dekripsi gagal (kunci AES salah)"}
    return {"ok": True, "reason": "paket valid dan berhasil dibuka", "content": isi}


def uji_paket_utuh(document_path, aes_key):
    """Kondisi 1: paket utuh harus terbuka dan isinya sama dengan dokumen asli."""
    hasil = open_package(str(document_path) + ".pkg", aes_key, PUBLIC_PATH)
    sama = hasil.get("content") == Path(document_path).read_bytes()
    return {"ok": hasil["ok"], "reason": hasil["reason"], "sama_dengan_asli": sama}


def uji_paket_diubah(document_path, aes_key):
    """Kondisi 2: ubah 1 byte ciphertext pada SALINAN paket, harus ditolak."""
    TMP.mkdir(exist_ok=True)
    paket = json.loads(Path(str(document_path) + ".pkg").read_text())
    ct = bytearray(base64.b64decode(paket["ciphertext"]))
    ct[5] ^= 0x01
    paket["ciphertext"] = base64.b64encode(bytes(ct)).decode()
    salinan = TMP / "paket_diubah.pkg"
    salinan.write_text(json.dumps(paket))
    hasil = open_package(salinan, aes_key, PUBLIC_PATH)
    return {"ok": hasil["ok"], "reason": hasil["reason"]}

# ---------- PASSWORD DARI ENVIRONMENT (untuk notebook) ----------
_ask_password_interaktif = ask_password


def ask_password(confirm=False):
    """Pakai variabel lingkungan KEY_PASSWORD jika ada, kalau tidak tanya lewat terminal."""
    pw = os.environ.get("KEY_PASSWORD")
    if pw:
        return pw.encode()
    return _ask_password_interaktif(confirm)

# ---------- PART I: CHALLENGE 1 - BLOCKCHAIN VERSI DOKUMEN ----------
def _block_hash(version, document_hash, previous_hash):
    teks = f"{version}|{document_hash}|{previous_hash}"
    return hashlib.sha256(teks.encode()).hexdigest()


def build_chain(document_paths):
    """Buat rantai blok: satu blok per versi dokumen."""
    chain, previous = [], "0" * 64
    for i, p in enumerate(document_paths, start=1):
        doc_hash = fingerprint(p)
        block = {"version": i, "document_hash": doc_hash, "previous_hash": previous,
                 "block_hash": _block_hash(i, doc_hash, previous)}
        chain.append(block)
        previous = block["block_hash"]
    return chain


def validate_chain(chain, document_paths=None):
    """Cek rantai. Jika document_paths diberikan, isi file tiap versi ikut dicek."""
    previous = "0" * 64
    for i, b in enumerate(chain):
        v = b["version"]
        if b["previous_hash"] != previous:
            return {"valid": False, "reason": f"blok versi {v}: previous_hash tidak cocok dengan blok sebelumnya"}
        if b["block_hash"] != _block_hash(v, b["document_hash"], b["previous_hash"]):
            return {"valid": False, "reason": f"blok versi {v}: block_hash tidak cocok (isi blok diubah)"}
        if document_paths is not None and fingerprint(document_paths[i]) != b["document_hash"]:
            return {"valid": False, "reason": f"blok versi {v}: isi file berbeda dari hash yang tercatat"}
        previous = b["block_hash"]
    return {"valid": True, "reason": "seluruh rantai valid"}


def demo_blockchain():
    """Bangun rantai 3 versi laporan, lalu serang versi lama dengan dua cara."""
    TMP.mkdir(exist_ok=True)
    isi = ["Draft laporan v1\n",
           "Draft laporan v2 (tambah bab pengujian)\n",
           "Draft laporan v3 (final)\n"]
    paths = []
    for i, teks in enumerate(isi, start=1):
        p = TMP / f"laporan_v{i}.txt"
        p.write_text(teks)
        paths.append(p)
    chain = build_chain(paths)
    hasil = {"1_rantai_awal": validate_chain(chain, paths)}

    # Serangan A: isi file versi 1 diubah
    paths[0].write_text("Draft laporan v1 DIUBAH\n")
    hasil["2_ubah_isi_versi_1"] = validate_chain(chain, paths)

    # Serangan B: penyerang ubah blok 1 dan menghitung ulang block_hash-nya
    palsu = [dict(b) for b in chain]
    palsu[0]["document_hash"] = fingerprint(paths[0])
    palsu[0]["block_hash"] = _block_hash(1, palsu[0]["document_hash"], palsu[0]["previous_hash"])
    hasil["3_ubah_blok_1_dan_hitung_ulang"] = validate_chain(palsu)
    return hasil

# ---------- PART I: CHALLENGE 3 - ML-DSA vs Ed25519 ----------
import time


def _rata_ms(fungsi, ulang):
    """Rata-rata waktu eksekusi fungsi dalam milidetik."""
    mulai = time.perf_counter()
    for _ in range(ulang):
        fungsi()
    return (time.perf_counter() - mulai) / ulang * 1000


def compare_signatures(n_ed=200, n_ml=10):
    """Bandingkan ukuran dan kecepatan Ed25519 dengan ML-DSA-65."""
    from dilithium_py.ml_dsa import ML_DSA_65
    pesan = Path(FOLDER / "surat_keterangan.txt").read_bytes()

    # Ed25519 (ukuran mentah)
    ed_priv = Ed25519PrivateKey.generate()
    ed_pub = ed_priv.public_key()
    ed_sig = ed_priv.sign(pesan)
    ed = {
        "algoritma": "Ed25519",
        "public_key_byte": len(ed_pub.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)),
        "private_key_byte": len(ed_priv.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
            serialization.NoEncryption())),
        "signature_byte": len(ed_sig),
        "keygen_ms": _rata_ms(Ed25519PrivateKey.generate, n_ed),
        "sign_ms": _rata_ms(lambda: ed_priv.sign(pesan), n_ed),
        "verify_ms": _rata_ms(lambda: ed_pub.verify(ed_sig, pesan), n_ed),
    }

    # ML-DSA-65
    pk, sk = ML_DSA_65.keygen()
    sig = ML_DSA_65.sign(sk, pesan)
    ml = {
        "algoritma": "ML-DSA-65",
        "public_key_byte": len(pk),
        "private_key_byte": len(sk),
        "signature_byte": len(sig),
        "keygen_ms": _rata_ms(ML_DSA_65.keygen, n_ml),
        "sign_ms": _rata_ms(lambda: ML_DSA_65.sign(sk, pesan), n_ml),
        "verify_ms": _rata_ms(lambda: ML_DSA_65.verify(pk, pesan, sig), n_ml),
        "verify_valid": ML_DSA_65.verify(pk, pesan, sig),
    }
    return [ed, ml]
