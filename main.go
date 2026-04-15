package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// GenerateKey membuat kunci 32-byte acak untuk AES-256
func GenerateKey() ([]byte, error) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	return key, nil
}

// EncryptFile mengenkripsi file tunggal menggunakan AES-GCM
func EncryptFile(filePath string, key []byte) error {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}

	// Seal(dst, nonce, plaintext, additionalData)
	ciphertext := gcm.Seal(nonce, nonce, data, nil)

	return os.WriteFile(filePath+".enc", ciphertext, 0644)
}

// DecryptFile mendekripsi file .enc kembali ke aslinya
func DecryptFile(filePath string, key []byte) error {
	ciphertext, err := os.ReadFile(filePath)
	if err != nil {
		return err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return fmt.Errorf("ciphertext terlalu pendek")
	}

	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return err
	}

	// Menghapus ekstensi .enc saat menyimpan hasil dekripsi
	outPath := filePath[:len(filePath)-4]
	return os.WriteFile(outPath, plaintext, 0644)
}

func main() {
	var choice int
	keyFile := "secret.key"

	for {
		fmt.Println("\n--- AES-256-GCM Folder Tool ---")
		fmt.Println("1. Generate Key")
		fmt.Println("2. Enkripsi Folder")
		fmt.Println("3. Dekripsi Folder")
		fmt.Println("4. Keluar")
		fmt.Print("Pilih opsi: ")
		fmt.Scanln(&choice)

		if choice == 1 {
			key, _ := GenerateKey()
			os.WriteFile(keyFile, key, 0600)
			fmt.Println("[+] Key berhasil dibuat dan disimpan di secret.key")

		} else if choice == 2 {
			key, _ := os.ReadFile(keyFile)
			fmt.Print("Masukkan path folder: ")
			var path string
			fmt.Scanln(&path)

			filepath.Walk(path, func(p string, info os.FileInfo, err error) error {
				if !info.IsDir() && filepath.Ext(p) != ".enc" && filepath.Base(p) != keyFile {
					EncryptFile(p, key)
					os.Remove(p) // Hapus file asli setelah enkripsi
					fmt.Printf("Encrypted: %s\n", p)
				}
				return nil
			})

		} else if choice == 3 {
			key, _ := os.ReadFile(keyFile)
			fmt.Print("Masukkan path folder: ")
			var path string
			fmt.Scanln(&path)

			filepath.Walk(path, func(p string, info os.FileInfo, err error) error {
				if !info.IsDir() && filepath.Ext(p) == ".enc" {
					err := DecryptFile(p, key)
					if err == nil {
						os.Remove(p) // Hapus file .enc setelah dekripsi
						fmt.Printf("Decrypted: %s\n", p)
					}
				}
				return nil
			})

		} else if choice == 4 {
			fmt.Println("Keluar")
			break
		} else {
			fmt.Println("Opsi tidak valid.")
		}
	}
}