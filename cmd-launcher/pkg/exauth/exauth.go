package exauth

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	baseURL       = "http://ex-server.ru"
	authPath      = "auth.php"
	joinPath      = "exUUIDAuth.php"
	encryptionKey = "EXLAU993fY72r19k"
	pcidSalt      = "d40f0d534a41d10f16dcc7e0778e3e5f"
	guidSalt      = "e06a193440dbf0475619592103b7b49a"
)

var (
	TokenExpireTime = 3600.0
	MinTimeBetween  = 0.5
)

type ExcAccount struct {
	Username string
	Password string
	Token    string
	UUID     string
	AuthTime float64
	PCID     string
	GUID     string
	cryptor  *ECBCryptor
}

type ECBCryptor struct {
	block cipher.Block
}

func NewECBCryptor(key []byte) *ECBCryptor {
	block, _ := aes.NewCipher(key)
	return &ECBCryptor{block: block}
}

func (e *ECBCryptor) Encrypt(data []byte) []byte {
	bs := e.block.BlockSize()
	padding := bs - (len(data)%bs)
	padtext := bytes.Repeat([]byte{byte(padding)}, int(padding))
	data = append(data, padtext...)
	out := make([]byte, len(data))
	for i := 0; i < len(data); i += bs {
		e.block.Encrypt(out[i:i+bs], data[i:i+bs])
	}
	return out
}

func (e *ECBCryptor) Decrypt(data []byte) []byte {
	if len(data)%e.block.BlockSize() != 0 || len(data) == 0 {
		return nil
	}
	out := make([]byte, len(data))
	for i := 0; i < len(data); i += e.block.BlockSize() {
		e.block.Decrypt(out[i:i+e.block.BlockSize()], data[i:i+e.block.BlockSize()])
	}
	padding := out[len(out)-1]
	if int(padding) > len(out) {
		return nil
	}
	return out[:len(out)-int(padding)]
}

func NewExcAccount(username, password string) *ExcAccount {
	pcid := md5.Sum([]byte(strings.ToLower(username) + pcidSalt))
	guid := uuid.NewMD5(uuid.Must(uuid.NewRandom()), []byte(strings.ToLower(username)+guidSalt))
	return &ExcAccount{
		Username: username,
		Password: password,
		PCID:     hex.EncodeToString(pcid[:]),
		GUID:     guid.String(),
		cryptor:  NewECBCryptor([]byte(encryptionKey)),
	}
}

func (e *ExcAccount) encryptRequest(data interface{}) string {
	raw, _ := json.Marshal(data)
	enc := e.cryptor.Encrypt(raw)
	return base64.StdEncoding.EncodeToString(enc)
}

func (e *ExcAccount) decryptResponse(data string) []byte {
	dec, _ := base64.StdEncoding.DecodeString(data)
	return e.cryptor.Decrypt(dec)
}

// gzipUnpack распаковывает gzip, если нужно
func gzipUnpack(data []byte) ([]byte, error) {
	if len(data) < 2 || data[0] != 0x1f || data[1] != 0x8b {
		return data, nil // не gzip
	}
	r, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

func (e *ExcAccount) Auth() error {
	payload := map[string]string{
		"login":    e.Username,
		"password": e.Password,
		"pcid":     e.PCID,
		"guid":     e.GUID,
	}
	enc := e.encryptRequest(payload)

	reqURL := baseURL + "/" + authPath
	req, err := http.NewRequest("POST", reqURL, strings.NewReader(enc))
	if err != nil {
		return err
	}
	req.Header.Set("Host", "ex-server.ru")
	req.Header.Set("Accept-Encoding", "gzip,deflate")
	req.Header.Set("Content-Type", "text/html; charset=ISO-8859-1")
	req.Header.Set("Connection", "Keep-Alive")
	req.Header.Set("User-Agent", "Apache-HttpClient/4.3.3 (java 1.5)")

	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	// распаковываем gzip, если нужно
	body, err = gzipUnpack(body)
	if err != nil {
		return fmt.Errorf("gzip unpack failed: %w (hex: %s)", err, hex.EncodeToString(body))
	}

	dec := e.decryptResponse(string(body))
	if dec == nil {
		return fmt.Errorf("failed to decrypt body (hex: %s)", hex.EncodeToString(body))
	}

	fmt.Println("<<< Excalibur auth response (decrypted):", string(dec))

	var result map[string]interface{}
	if err := json.Unmarshal(dec, &result); err != nil {
		return fmt.Errorf("invalid json: %w", err)
	}

	if result["result"] != "success" {
		msg, _ := result["message"].(string)
		return fmt.Errorf("auth failed: %s", msg)
	}

	user, ok := result["user"].(map[string]interface{})
	if !ok {
		return fmt.Errorf("no user object in response")
	}
	e.Token, _ = user["session"].(string)
	e.UUID, _ = user["uuid"].(string)
	e.AuthTime = float64(time.Now().Unix())

	if e.Token == "" || e.UUID == "" {
		return fmt.Errorf("missing session or uuid in response")
	}
	return nil
}

func (e *ExcAccount) Join(serverID string) error {
	if time.Since(time.Unix(int64(e.AuthTime), 0)).Seconds() > TokenExpireTime {
		if err := e.Auth(); err != nil {
			return err
		}
	}
	payload := map[string]string{
		"accessToken":     e.Token,
		"selectedProfile": e.UUID,
		"serverId":        serverID,
	}
	jsonPayload, _ := json.Marshal(payload)

	reqURL := baseURL + "/" + joinPath + "?action=join"
	req, err := http.NewRequest("POST", reqURL, bytes.NewBuffer(jsonPayload))
	if err != nil {
		return err
	}
	req.Header.Set("Host", "ex-server.ru")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connection", "Keep-Alive")
	req.Header.Set("User-Agent", "Java/1.8.0_332")

	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	var result map[string]interface{}
	json.Unmarshal(body, &result)

	if result["error"] != nil {
		msg, _ := result["errorMessage"].(string)
		return fmt.Errorf("join failed: %s", msg)
	}
	return nil
}
