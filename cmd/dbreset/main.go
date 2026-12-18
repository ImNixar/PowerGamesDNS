package main

import (
	"fmt"
	"log"
	"os"

	"github.com/ImNixar/PowerGamesDNS/internal/crypto"
	"github.com/ImNixar/PowerGamesDNS/internal/database"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintf(os.Stderr, "Usage: %s <data.db> <master.key> <new_password>\n", os.Args[0])
		os.Exit(2)
	}
	dbPath, keyPath, newPwd := os.Args[1], os.Args[2], os.Args[3]

	key, err := crypto.LoadMasterKey(keyPath)
	if err != nil {
		log.Fatalf("load master key: %v", err)
	}
	cipher, err := crypto.NewCipher(key)
	if err != nil {
		log.Fatalf("init cipher: %v", err)
	}
	db, err := database.OpenExisting(dbPath, cipher)
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	defer db.Close()

	srv := &database.ServerSettings{}
	if _, err := db.GetSetting("server", srv); err != nil {
		log.Fatalf("read server settings: %v", err)
	}
	if err := crypto.ValidatePasswordStrength(newPwd, srv.AdminUsername); err != nil {
		log.Fatalf("password policy error: %v", err)
	}
	hash, err := crypto.HashPassword(newPwd)
	if err != nil {
		log.Fatalf("hash password: %v", err)
	}
	if err := srv.UpdateAndPersist(db, func(s *database.ServerSettings) {
		s.AdminPassword = hash
		s.AdminPasswordWeak = false
	}); err != nil {
		log.Fatalf("persist server settings: %v", err)
	}

	auth := &database.AuthSettings{}
	_, _ = db.GetSetting("auth", auth)
	if err := auth.DisableTOTP(db); err != nil {
		log.Fatalf("disable TOTP: %v", err)
	}
	fmt.Println("Admin password reset and 2FA disabled successfully.")
}
