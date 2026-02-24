#include <cryptlib.h>
#include <aes.h>
#include <rsa.h>
#include <osrng.h>
#include <modes.h>
#include <filters.h>
#include <files.h>

#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <filesystem>
#include <algorithm>
#include <cctype>
#include <stdexcept>
#include <cstring>

using namespace CryptoPP;
namespace fs = std::filesystem;

// ────────────────────────────────────────────────
// KONFIGURASI
// ────────────────────────────────────────────────
const std::string PRIVATE_KEY_FILE   = "rsa_private.der";
const std::string AES_KEY_ENC_FILE   = "aes_key.enc";
const std::string ENCRYPTED_SUFFIX   = ".lazy";

// ────────────────────────────────────────────────
// HELPER - Improved version
// ────────────────────────────────────────────────
bool ends_with(const std::string& str, const std::string& suffix) {
    if (suffix.size() > str.size()) return false;
    return str.compare(str.size() - suffix.size(), suffix.size(), suffix) == 0;
}

bool ends_with_ci(const std::string& str, const std::string& suffix) {
    if (suffix.size() > str.size()) return false;
    
    // Case-insensitive comparison
    for (size_t i = 0; i < suffix.size(); ++i) {
        if (std::tolower(str[str.size() - suffix.size() + i]) != std::tolower(suffix[i]))
            return false;
    }
    return true;
}

std::string read_file_binary(const std::string& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) throw std::runtime_error("Cannot open: " + path);
    auto sz = f.tellg();
    std::string buf(sz, '\0');
    f.seekg(0);
    f.read(&buf[0], sz);
    return buf;
}

// ────────────────────────────────────────────────
// Load & decrypt AES key menggunakan RSA private key
// ────────────────────────────────────────────────
SecByteBlock load_and_decrypt_aes_key() {
    if (!fs::exists(PRIVATE_KEY_FILE)) {
        throw std::runtime_error("rsa_private.der tidak ditemukan");
    }
    if (!fs::exists(AES_KEY_ENC_FILE)) {
        throw std::runtime_error("aes_key.enc tidak ditemukan");
    }

    std::string enc_aes = read_file_binary(AES_KEY_ENC_FILE);

    RSA::PrivateKey privkey;
    FileSource fs(PRIVATE_KEY_FILE.c_str(), true);
    privkey.Load(fs);

    AutoSeededRandomPool rng;
    RSAES_OAEP_SHA_Decryptor decryptor(privkey);

    std::string aes_plain;
    StringSource ss(enc_aes, true,
        new PK_DecryptorFilter(rng, decryptor,
            new StringSink(aes_plain)
        )
    );

    if (aes_plain.size() != 32) {
        throw std::runtime_error("Panjang AES key setelah dekripsi bukan 32 byte (AES-256)");
    }

    return SecByteBlock(reinterpret_cast<const byte*>(aes_plain.data()), 32);
}

// ────────────────────────────────────────────────
// Dekripsi satu file .lazy
// ────────────────────────────────────────────────
void decrypt_one_file(const std::string& locked_path, const SecByteBlock& aes_key) {
    try {
        std::string content = read_file_binary(locked_path);

        if (content.size() < AES::BLOCKSIZE) {
            std::cerr << "[!] File terlalu kecil (tidak ada IV): " << locked_path << "\n";
            return;
        }

        // IV ada di 16 byte pertama
        byte iv[AES::BLOCKSIZE];
        std::memcpy(iv, content.data(), AES::BLOCKSIZE);

        // Ciphertext mulai dari byte ke-16
        std::string ciphertext = content.substr(AES::BLOCKSIZE);

        CBC_Mode<AES>::Decryption dec;
        dec.SetKeyWithIV(aes_key, aes_key.size(), iv);

        std::string plaintext;
        StringSource ss(ciphertext, true,
            new StreamTransformationFilter(dec,
                new StringSink(plaintext)
            )
        );

        // Kembalikan nama file asli (hilangkan .lazy)
        std::string original_path = locked_path;
        
        // DEBUG: Print original path before modification
        std::cout << "[DEBUG] Original locked path: " << locked_path << "\n";
        
        // Cek apakah file berakhiran .lazy (case insensitive)
        if (ends_with_ci(original_path, ENCRYPTED_SUFFIX)) {
            // Hapus .lazy dari akhir string
            original_path.erase(original_path.size() - ENCRYPTED_SUFFIX.size());
            std::cout << "[DEBUG] After removing suffix: " << original_path << "\n";
        } else {
            std::cout << "[WARN] File tidak berakhiran .lazy? " << locked_path << "\n";
        }

        // Tulis hasil dekripsi
        FileSink out(original_path.c_str());
        out.Put(reinterpret_cast<const byte*>(plaintext.data()), plaintext.size());

        std::cout << "[+] Berhasil dekripsi\n";
        std::cout << "    " << locked_path << "\n";
        std::cout << " →  " << original_path << "\n";

        // Opsional: hapus file .lazy setelah berhasil
        // fs::remove(locked_path);

    } catch (const std::exception& e) {
        std::cerr << "[!] Gagal dekripsi " << locked_path << " : " << e.what() << "\n";
    }
}

// ────────────────────────────────────────────────
// Cari semua file .lazy secara rekursif
// ────────────────────────────────────────────────
void decrypt_recursive(const std::string& start_dir, const SecByteBlock& aes_key) {
    int count = 0;
    try {
        for (const auto& entry : fs::recursive_directory_iterator(
                start_dir, fs::directory_options::skip_permission_denied)) {

            if (!entry.is_regular_file()) continue;

            std::string path = entry.path().string();

            if (ends_with_ci(path, ENCRYPTED_SUFFIX)) {
                std::cout << "\n[" << ++count << "] Memproses: " << path << "\n";
                decrypt_one_file(path, aes_key);
            }
        }
        
        if (count == 0) {
            std::cout << "[!] Tidak ada file dengan ekstensi " << ENCRYPTED_SUFFIX << " ditemukan.\n";
        }
    } catch (const std::exception& e) {
        std::cerr << "[!] Error saat traverse direktori " << start_dir << " : " << e.what() << "\n";
    }
}

// ────────────────────────────────────────────────
// MAIN
// ────────────────────────────────────────────────
int main(int argc, char* argv[]) {
    try {
        std::cout << "[*] Memuat dan mendekripsi AES key...\n";
        SecByteBlock aes_key = load_and_decrypt_aes_key();
        std::cout << "[+] AES-256 key berhasil dimuat (" << aes_key.size() << " bytes)\n\n";

        // Tentukan direktori awal
        std::string start_dir;
        
        if (argc > 1) {
            start_dir = argv[1];  // Bisa tentukan direktori dari command line
        } else {
            start_dir = ".";  // Default: direktori saat ini
        }
        
        std::cout << "[*] Mulai dekripsi dari: " << fs::absolute(start_dir) << "\n";
        std::cout << "[*] Mencari file dengan ekstensi: " << ENCRYPTED_SUFFIX << "\n\n";
        
        decrypt_recursive(start_dir, aes_key);

        std::cout << "\n[+] Proses dekripsi selesai.\n";
        std::cout << "    File yang berhasil didekripsi sudah kembali ke nama & ekstensi asli.\n";

    } catch (const std::exception& e) {
        std::cerr << "\n[ERROR] " << e.what() << "\n";
        std::cerr << "Pastikan:\n";
        std::cerr << " 1. " << PRIVATE_KEY_FILE << " ada di folder yang sama\n";
        std::cerr << " 2. " << AES_KEY_ENC_FILE << " ada di folder yang sama\n";
        return 1;
    }

    return 0;
}
