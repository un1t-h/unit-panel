package panel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"vpnpanel/internal/secret"
)

// sshTarget — параметры подключения к узлу.
type sshTarget struct {
	Address string
	Port    int
	User    string
	Auth    string // password | key
	Secret  []byte
}

// hostKeyError возвращает отпечаток ключа, если он ещё не подтверждён.
type hostKeyError struct {
	Fingerprint string
	KeyType     string
}

func (e *hostKeyError) Error() string {
	return "хост-ключ не подтверждён: " + e.Fingerprint
}

func (t sshTarget) addr() string {
	port := t.Port
	if port == 0 {
		port = 22
	}
	return net.JoinHostPort(t.Address, strconv.Itoa(port))
}

// sshAuth готовит методы аутентификации.
func (t sshTarget) sshAuth() ([]ssh.AuthMethod, error) {
	switch t.Auth {
	case "password":
		if len(t.Secret) == 0 {
			return nil, errors.New("не задан пароль SSH")
		}
		return []ssh.AuthMethod{ssh.Password(string(t.Secret))}, nil
	case "key":
		if len(t.Secret) == 0 {
			return nil, errors.New("не задан приватный ключ SSH")
		}
		signer, err := ssh.ParsePrivateKey(t.Secret)
		if err != nil {
			return nil, fmt.Errorf("ключ SSH не разбирается (нужен ключ без пароля): %w", err)
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	default:
		return nil, fmt.Errorf("неизвестный способ аутентификации %q", t.Auth)
	}
}

// sshConnect подключается к узлу. Если expectedFingerprint пуст, возвращается
// hostKeyError с фактическим отпечатком — это и есть шаг подтверждения.
func sshConnect(ctx context.Context, t sshTarget, expectedFingerprint string) (*ssh.Client, error) {
	auth, err := t.sshAuth()
	if err != nil {
		return nil, err
	}
	cfg := &ssh.ClientConfig{
		User:    t.User,
		Auth:    auth,
		Timeout: 15 * time.Second,
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			fp := ssh.FingerprintSHA256(key)
			if expectedFingerprint == "" {
				return &hostKeyError{Fingerprint: fp, KeyType: key.Type()}
			}
			if !secret.Equal(fp, expectedFingerprint) {
				return fmt.Errorf("отпечаток хост-ключа не совпадает: получен %s", fp)
			}
			return nil
		},
	}

	dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	type result struct {
		client *ssh.Client
		err    error
	}
	ch := make(chan result, 1)
	go func() {
		client, dialErr := ssh.Dial("tcp", t.addr(), cfg)
		ch <- result{client, dialErr}
	}()

	select {
	case <-dctx.Done():
		return nil, errors.New("истекло время ожидания SSH-соединения")
	case r := <-ch:
		return r.client, r.err
	}
}

// sshRun выполняет команду и возвращает вывод и код возврата.
func sshRun(client *ssh.Client, cmd string) (stdout, stderr string, code int, err error) {
	sess, err := client.NewSession()
	if err != nil {
		return "", "", -1, err
	}
	defer sess.Close()
	var out, errBuf bytes.Buffer
	sess.Stdout = &out
	sess.Stderr = &errBuf
	err = sess.Run(cmd)
	stdout, stderr = out.String(), errBuf.String()
	var exitErr *ssh.ExitError
	if errors.As(err, &exitErr) {
		return stdout, stderr, exitErr.ExitStatus(), nil
	}
	if err != nil {
		return stdout, stderr, -1, err
	}
	return stdout, stderr, 0, nil
}

// sshWrite загружает данные в файл на узле.
func sshWrite(client *ssh.Client, path string, data []byte, mode string) error {
	sess, err := client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	sess.Stdin = bytes.NewReader(data)
	cmd := fmt.Sprintf("mkdir -p %s && cat > %s && chmod %s %s",
		shellQuote(dirOf(path)), shellQuote(path), mode, shellQuote(path))
	if out, err := sess.CombinedOutput(cmd); err != nil {
		return fmt.Errorf("запись %s: %w (%s)", path, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func dirOf(p string) string {
	if i := strings.LastIndexByte(p, '/'); i > 0 {
		return p[:i]
	}
	return "/"
}

// shellQuote экранирует строку для POSIX shell.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// sudoPrefix возвращает префикс для выполнения команды с нужными правами.
func sudoPrefix(user string, hasRoot bool) string {
	if hasRoot {
		return ""
	}
	_ = user
	return "sudo -n "
}

// sshRunRoot выполняет команду от root (напрямую или через sudo -n).
func sshRunRoot(client *ssh.Client, cmd string, isRoot bool) (string, string, int, error) {
	if isRoot {
		return sshRun(client, cmd)
	}
	return sshRun(client, "sudo -n sh -c "+shellQuote(cmd))
}

// sshWriteRoot загружает файл с правами root.
func sshWriteRoot(client *ssh.Client, path string, data []byte, mode string, isRoot bool) error {
	if isRoot {
		return sshWrite(client, path, data, mode)
	}
	tmp := "/tmp/vpnpanel-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if err := sshWrite(client, tmp, data, "600"); err != nil {
		return err
	}
	cmd := fmt.Sprintf("sudo -n install -m %s %s %s && rm -f %s", mode, shellQuote(tmp), shellQuote(path), shellQuote(tmp))
	if out, _, code, err := sshRun(client, cmd); err != nil || code != 0 {
		return fmt.Errorf("установка %s: %v %s", path, err, strings.TrimSpace(out))
	}
	return nil
}
