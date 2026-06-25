package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

var googleOauthConfig *oauth2.Config

// State token acak untuk mencegah serangan CSRF
const oauthStateString = "random_state_string_untuk_keamanan"

// loadEnv membaca file .env secara manual dan memasukkannya ke environment variables.
func loadEnv(filename string) {
	file, err := os.Open(filename)
	if err != nil {
		return // Abaikan jika file .env tidak ditemukan
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		// Abaikan komentar dan baris kosong
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}

		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])

		// Hapus tanda kutip jika ada
		val = strings.Trim(val, `"'`)

		os.Setenv(key, val)
	}
}

func init() {
	// Panggil loadEnv untuk membaca file .env di folder yang sama
	loadEnv(".env")

	// Membaca dari environment variables.
	clientID := os.Getenv("GOOGLE_CLIENT_ID")
	clientSecret := os.Getenv("GOOGLE_CLIENT_SECRET")
	redirectURL := os.Getenv("GOOGLE_REDIRECT_URL")

	if redirectURL == "" {
		redirectURL = "http://localhost:8080/auth/google/callback"
	}

	googleOauthConfig = &oauth2.Config{
		RedirectURL:  redirectURL,
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Scopes: []string{
			"https://www.googleapis.com/auth/userinfo.profile",
			"https://www.googleapis.com/auth/userinfo.email",
		},
		Endpoint: google.Endpoint,
	}
}

func main() {
	// Serve static page / info
	http.HandleFunc("/", handleHome)
	http.HandleFunc("/auth/google/login", handleGoogleLogin)
	http.HandleFunc("/auth/google/callback", handleGoogleCallback)

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	fmt.Printf("Server berjalan di http://localhost:%s\n", port)
	log.Fatal(http.ListenAndServe(":"+port, nil))
}

// 1. Halaman utama (Home)
func handleHome(w http.ResponseWriter, r *http.Request) {
	var html = `
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Google Login Test</title>
    <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-900 text-slate-100 flex items-center justify-center min-h-screen">
    <div class="bg-slate-800 p-8 rounded-2xl shadow-xl w-full max-w-md text-center border border-slate-700">
        <h1 class="text-3xl font-extrabold mb-2 bg-gradient-to-r from-blue-400 to-indigo-400 bg-clip-text text-transparent">Go Google OAuth</h1>
        <p class="text-slate-400 mb-8 text-sm">Demo implementasi Google OAuth2 dengan Backend Go</p>
        
        <a href="/auth/google/login" class="flex items-center justify-center gap-3 bg-white hover:bg-slate-100 text-slate-800 font-semibold py-3 px-6 rounded-xl transition duration-200 shadow-md">
            <svg class="w-5 h-5" viewBox="0 0 24 24">
                <path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z"/>
                <path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"/>
                <path fill="#FBBC05" d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.06H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.94l2.85-2.22.81-.63z"/>
                <path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.06l3.66 2.84c.87-2.6 3.3-4.52 6.16-4.52z"/>
            </svg>
            <span>Masuk dengan Google</span>
        </a>
    </div>
</body>
</html>
`
	fmt.Fprint(w, html)
}

// 2. Redirect ke Google Login
func handleGoogleLogin(w http.ResponseWriter, r *http.Request) {
	// Pastikan client ID & secret dikonfigurasi
	if googleOauthConfig.ClientID == "" || googleOauthConfig.ClientSecret == "" {
		http.Error(w, "Konfigurasi Google Client ID atau Client Secret belum di-set di environment variables (silakan check file .env)", http.StatusInternalServerError)
		return
	}
	url := googleOauthConfig.AuthCodeURL(oauthStateString)
	http.Redirect(w, r, url, http.StatusTemporaryRedirect)
}

// 3. Callback Handler
func handleGoogleCallback(w http.ResponseWriter, r *http.Request) {
	state := r.FormValue("state")
	if state != oauthStateString {
		log.Printf("invalid oauth state, expected '%s', got '%s'\n", oauthStateString, state)
		http.Redirect(w, r, "/", http.StatusTemporaryRedirect)
		return
	}

	code := r.FormValue("code")
	if code == "" {
		http.Error(w, "Code tidak ditemukan", http.StatusBadRequest)
		return
	}

	// Tukar code dengan Token
	token, err := googleOauthConfig.Exchange(context.Background(), code)
	if err != nil {
		log.Printf("Gagal menukar code dengan token: %v\n", err)
		http.Redirect(w, r, "/", http.StatusTemporaryRedirect)
		return
	}

	// Ambil data user
	userInfo, err := getUserInfo(token.AccessToken)
	if err != nil {
		log.Printf("Gagal mengambil data user: %v\n", err)
		http.Redirect(w, r, "/", http.StatusTemporaryRedirect)
		return
	}

	// Tampilkan data user yang berhasil login sebagai JSON berformat rapi
	var prettyJSON map[string]interface{}
	if err := json.Unmarshal(userInfo, &prettyJSON); err != nil {
		w.Header().Set("Content-Type", "text/plain")
		w.Write(userInfo)
		return
	}

	prettyBytes, err := json.MarshalIndent(prettyJSON, "", "    ")
	if err != nil {
		w.Header().Set("Content-Type", "text/plain")
		w.Write(userInfo)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(prettyBytes)
}

func getUserInfo(accessToken string) ([]byte, error) {
	resp, err := http.Get("https://www.googleapis.com/oauth2/v2/userinfo?access_token=" + accessToken)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	return data, nil
}
