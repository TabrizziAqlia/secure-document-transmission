# UAS Keamanan dan Integritas Data - Kelompok 6

Sistem sederhana pengiriman dokumen rahasia berbasis Python: dokumen dienkripsi (AES-GCM), diberi sidik jari (SHA-256), ditandatangani (Ed25519), lalu diuji terhadap 5 skenario serangan. Laporan akhir dikirim ke dosen dengan OpenPGP (Kleopatra). Semua data uji pada repositori ini fiktif.

Mata kuliah: Keamanan dan Integritas Data, S-1 Sains Data, UNESA, Semester Ganjil 2026/2027.

## Anggota Kelompok 6
- Rava Dwi Andika - 25031554039
- Welfee Putri Sukardi - 25031554205
- Tabrizzi Aqlia - 25031554008

## Algoritma yang dipakai
| Algoritma | Jenis kunci | Properti yang dijaga | Peran |
|---|---|---|---|
| AES-GCM (256-bit) | Simetris | Confidentiality dan integrity | Enkripsi isi dokumen |
| SHA-256 | Tanpa kunci | Integrity | Sidik jari file |
| Ed25519 | Asimetris | Authentication dan non-repudiation | Tanda tangan digital kelompok |
| OpenPGP (Kleopatra) | Asimetris + simetris | Confidentiality dan authentication | Mengirim laporan akhir ke dosen |

Ada dua pasang kunci yang berbeda:
1. **Ed25519** dibuat oleh kode Python. Public key `public_key_Group_6.pem` ada di repo, private key `private_key.pem` hanya di komputer lokal.
2. **OpenPGP** dibuat di Kleopatra. Public key `public_key_openpgp_Group_6.asc` ada di repo, private key tidak pernah dibagikan.

## Isi repositori
| File | Keterangan |
|---|---|
| `UAS_KID_Notebook_EN.ipynb` | Notebook Setup, Part A sampai F, dan Challenge bonus, semua sel sudah dijalankan |
| `kid_lib.py` | Semua fungsi: hash, AES-GCM, Ed25519, verifier, paket dokumen, challenge |
| `final_project/` | 3 file uji (`surat_keterangan.txt`, `scores.csv`, `transkrip.pdf`) dan tanda tangan `.sig` |
| `public_key_Group_6.pem` | Public key Ed25519 kelompok |
| `public_key_openpgp_Group_6.asc` | Public key OpenPGP kelompok |
| `requirements.txt` | Daftar library |
| `.gitignore` | Mencegah kunci rahasia ikut terunggah |

File `.enc`, `.pkg`, `aes.key`, dan `private_key.pem` sengaja tidak diunggah. File-file itu dibuat ulang saat notebook dijalankan.
## Cara menjalankan

Butuh Python 3.10 atau lebih baru.

### Windows (Command Prompt)

    git clone https://github.com/TabrizziAqlia/secure-document-transmission
    cd secure-document-transmission
    python -m venv .venv
    .venv\Scripts\activate
    pip install -r requirements.txt
    set /p KEY_PASSWORD=Password kunci kelompok: 
    python -m jupyter nbconvert --to notebook --execute --inplace UAS_KID_Notebook_EN.ipynb
    set KEY_PASSWORD=

### macOS (Terminal)

    git clone https://github.com/TabrizziAqlia/secure-document-transmission
    cd secure-document-transmission
    python3 -m venv .venv
    source .venv/bin/activate
    pip install --upgrade pip
    pip install -r requirements.txt
    read -s -p "Password kunci kelompok: " KEY_PASSWORD; export KEY_PASSWORD
    python3 -m jupyter nbconvert --to notebook --execute --inplace UAS_KID_Notebook_EN.ipynb
    unset KEY_PASSWORD

Password kunci dibaca dari variabel lingkungan `KEY_PASSWORD`, jadi tidak pernah ditulis di kode atau di GitHub. Notebook juga bisa dibuka lewat VS Code (ekstensi Python dan Jupyter) atau Google Colab.

**Peringatan:** `private_key.pem` tidak ada di repo. Jika notebook dijalankan di komputer yang tidak punya file itu, notebook akan membuat pasangan kunci Ed25519 baru dan menimpa `public_key_Group_6.pem`, sehingga file `.sig` bawaan repo tidak lagi cocok. Untuk sekadar mencoba, jalankan di salinan folder, jangan di-commit.
## Ringkasan hasil 5 skenario serangan
| No | Serangan | Kemampuan penyerang | Hasil |
|---|---|---|---|
| 1 | Membaca file terenkripsi | Punya file, tanpa kunci | Isi tidak terbaca, teks asli tidak ditemukan di file `.enc` |
| 2 | Mengubah 1 byte file terenkripsi | Akses tulis, tanpa kunci | Dekripsi gagal (`InvalidTag`), perubahan terdeteksi |
| 3 | Mengubah dokumen bertanda tangan | Akses tulis, tanpa private key | Verifikasi gagal (`valid: False`) |
| 4 | Mengirim atas nama kelompok lain | Hanya punya private key sendiri | Verifikasi dengan public key asli gagal (`valid: False`) |
| 5 | Mengubah dokumen dan menghitung ulang hash | Tahu algoritma, tanpa kunci | Pengecekan hash saja lolos (tertipu), verifikasi tanda tangan gagal |

## Document package
Urutan yang dipilih: **Encrypt-then-Sign**. Dokumen dienkripsi dengan AES-GCM, lalu `nonce + ciphertext` ditandatangani dengan Ed25519. Penerima memverifikasi tanda tangan lebih dulu, baru mendekripsi, sehingga paket yang diubah ditolak sebelum didekripsi. Format paket adalah JSON (`.pkg`) berisi `filename`, `nonce`, `ciphertext`, dan `signature` (base64).

## Challenge bonus
- **Challenge 1 (blockchain versi dokumen):** perubahan pada versi lama terdeteksi, termasuk jika penyerang menghitung ulang hash bloknya.
- **Challenge 3 (ML-DSA-65 vs Ed25519):** ML-DSA lebih besar (public key 1952 byte, signature 3309 byte, dibanding 32 dan 64 byte) dan lebih lambat pada implementasi Python murni, tetapi tahan terhadap komputer kuantum.

## Pengiriman laporan ke dosen
Laporan PDF dienkripsi dengan public key dosen dan ditandatangani dengan private key OpenPGP kelompok. Fingerprint kunci OpenPGP kelompok: `1D4B 5B3E 5C29 7170 BA5F 91FC A653 51AE D13A DE32`.

Kunci publik dosen: `kunci_publik_dosen_KID.asc`. Fingerprint kunci OpenPGP dosen (sabrina <sabrinaamelialevi@unesa.ac.id>), sudah dicocokkan dengan file dari dosen: `9427 8645 31E9 6A90 354F 8C54 1DBE 118E AB88 6731`.

## Catatan keamanan
- `private_key.pem`, `aes.key`, dan private key OpenPGP tidak diunggah (lihat `.gitignore`).
- Private key Ed25519 disimpan terenkripsi dengan password.
