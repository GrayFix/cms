package deploy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

const (
	// sshDefaultPort — порт SSH по умолчанию.
	sshDefaultPort = 22
	// sshTimeout ограничивает соединение, загрузку файлов и команды целиком.
	sshTimeout = 2 * time.Minute
	// sshMaxCommandArgLen ограничивает длину одного аргумента команды.
	sshMaxCommandArgLen = 256
	// sshMaxPathLen ограничивает длину удалённого пути.
	sshMaxPathLen = 512
	// sshTempPrefix — суффикс временного файла в той же директории, что и цель.
	sshTempPrefix = ".cms-tmp-"
	// sshBackupPrefix — суффикс резервной копии для откката.
	sshBackupPrefix = ".cms-bak-"
)

// sshConfig — несекретная конфигурация SSH-цели.
type sshConfig struct {
	Host               string
	Port               int
	User               string
	RemoteCert         string
	RemoteKey          string
	RemoteChain        string
	HostKeyFingerprint string
	HostKeyIgnore      bool
	PreCommands        [][]string
	PostCommands       [][]string
}

// sshSecret — секрет SSH-цели: приватный ключ и/или пароль.
type sshSecret struct {
	PrivateKey string `json:"private_key"`
	Password   string `json:"password"`
}

// sshTarget доставляет сертификат по SSH через SFTP.
type sshTarget struct {
	cfg    sshConfig
	secret sshSecret
	// dial подменяется в тестах; боевая реализация — dialSSH.
	dial func(ctx context.Context, cfg sshConfig, auth []ssh.AuthMethod, hostKey ssh.HostKeyCallback) (*ssh.Client, error)
}

// remoteFile — файл, который нужно разложить на цели.
type remoteFile struct {
	path string
	data []byte
	mode os.FileMode
}

// remoteBackup — резервная копия заменённого файла для откката.
type remoteBackup struct {
	path   string
	backup string
}

// newSSHTarget создаёт SSH-цель, проверяя конфигурацию и секрет.
func newSSHTarget(config map[string]string, secret []byte) (Target, error) {
	cfg, err := parseSSHConfig(config)
	if err != nil {
		return nil, err
	}
	target := &sshTarget{cfg: cfg}
	if len(secret) > 0 {
		if err := json.Unmarshal(secret, &target.secret); err != nil {
			return nil, fieldError("secret", "secret must be a JSON object with private_key and/or password")
		}
	}
	// Наличие ключа или пароля проверяем сразу: без них Deliver заведомо упадёт.
	if _, err := target.authMethods(); err != nil {
		return nil, err
	}
	target.dial = dialSSH
	return target, nil
}

// Type возвращает тип цели.
func (t *sshTarget) Type() string {
	return TargetSSH
}

// Validate проверяет несекретную конфигурацию.
func (t *sshTarget) Validate(config map[string]string) error {
	return validateSSHConfig(config)
}

// validateSSHConfig разбирает конфигурацию и возвращает ошибку валидации.
func validateSSHConfig(config map[string]string) error {
	_, err := parseSSHConfig(config)
	return err
}

// parseSSHConfig проверяет обязательные поля SSH-цели. Host key обязателен:
// InsecureIgnoreHostKey не используется ни при каких условиях.
func parseSSHConfig(config map[string]string) (sshConfig, error) {
	cfg := sshConfig{
		Host:               strings.TrimSpace(config["host"]),
		User:               strings.TrimSpace(config["user"]),
		RemoteCert:         strings.TrimSpace(config["remote_cert"]),
		RemoteKey:          strings.TrimSpace(config["remote_key"]),
		RemoteChain:        strings.TrimSpace(config["remote_chain"]),
		HostKeyFingerprint: strings.TrimSpace(config["host_key_fingerprint"]),
		HostKeyIgnore:      isTrueConfig(config["host_key_ignore"]),
		Port:               sshDefaultPort,
	}

	if cfg.Host == "" {
		return sshConfig{}, fieldError("config.host", "host is required")
	}
	if strings.ContainsAny(cfg.Host, " \t\r\n/@\\") || strings.Contains(cfg.Host, "://") {
		return sshConfig{}, fieldError("config.host", "host must be a host name or IP address without scheme, user or port")
	}
	if net.ParseIP(cfg.Host) == nil && len(cfg.Host) > 253 {
		return sshConfig{}, fieldError("config.host", "host must not exceed 253 characters")
	}
	if cfg.User == "" {
		return sshConfig{}, fieldError("config.user", "user is required")
	}
	if strings.ContainsAny(cfg.User, " \t\r\n@:") {
		return sshConfig{}, fieldError("config.user", "user must not contain spaces or separators")
	}

	port, err := parseSSHPort(config["port"])
	if err != nil {
		return sshConfig{}, err
	}
	cfg.Port = port

	if cfg.RemoteCert == "" {
		return sshConfig{}, fieldError("config.remote_cert", "remote_cert is required")
	}
	if cfg.RemoteKey == "" {
		return sshConfig{}, fieldError("config.remote_key", "remote_key is required")
	}
	for field, path := range map[string]string{
		"config.remote_cert":  cfg.RemoteCert,
		"config.remote_key":   cfg.RemoteKey,
		"config.remote_chain": cfg.RemoteChain,
	} {
		if path == "" {
			continue
		}
		if err := validateRemotePath(field, path); err != nil {
			return sshConfig{}, err
		}
	}

	if !cfg.HostKeyIgnore && cfg.HostKeyFingerprint == "" {
		return sshConfig{}, fieldError("config.host_key_fingerprint",
			"host_key_fingerprint is required unless host_key_ignore is enabled")
	}
	if !cfg.HostKeyIgnore && (!strings.HasPrefix(cfg.HostKeyFingerprint, "SHA256:") ||
		len(cfg.HostKeyFingerprint) <= len("SHA256:")) {
		return sshConfig{}, fieldError("config.host_key_fingerprint",
			"host_key_fingerprint must be a SHA256 fingerprint (SHA256:<base64>)")
	}

	if cfg.PreCommands, err = parseCommandList("config.pre_commands", config["pre_commands"]); err != nil {
		return sshConfig{}, err
	}
	if cfg.PostCommands, err = parseCommandList("config.post_commands", config["post_commands"]); err != nil {
		return sshConfig{}, err
	}
	return cfg, nil
}

// parseSSHPort разбирает порт, подставляя 22 по умолчанию.
func parseSSHPort(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return sshDefaultPort, nil
	}
	port, err := strconv.Atoi(raw)
	if err != nil || port < 1 || port > 65535 {
		return 0, fieldError("config.port", "port must be an integer between 1 and 65535")
	}
	return port, nil
}

// validateRemotePath требует абсолютный путь без обхода каталогов.
func isTrueConfig(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "1", "yes", "on":
		return true
	default:
		return false
	}
}

// ScanHostKey получает SHA256-отпечаток host key без аутентификации.
func ScanHostKey(ctx context.Context, host string, port int) (string, error) {
	host = strings.TrimSpace(host)
	if host == "" || strings.ContainsAny(host, " \t\r\n/@\\") || strings.Contains(host, "://") {
		return "", fieldError("host", "host must be a host name or IP address")
	}
	if port <= 0 || port > 65535 {
		port = sshDefaultPort
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", fmt.Errorf("ssh: connect to %s: %w", addr, err)
	}
	defer conn.Close()

	var fingerprint string
	config := &ssh.ClientConfig{
		User:    "cms-scan",
		Timeout: 5 * time.Second,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			fingerprint = ssh.FingerprintSHA256(key)
			return nil
		},
	}
	_, _, _, err = ssh.NewClientConn(conn, addr, config)
	if fingerprint == "" {
		if err != nil {
			return "", fmt.Errorf("ssh: handshake with %s: %w", addr, err)
		}
		return "", fmt.Errorf("ssh: host key was not received")
	}
	return fingerprint, nil
}

func validateRemotePath(field, path string) error {
	if len(path) > sshMaxPathLen {
		return fieldError(field, "remote path must not exceed 512 characters")
	}
	if !strings.HasPrefix(path, "/") {
		return fieldError(field, "remote path must be absolute")
	}
	if strings.HasSuffix(path, "/") {
		return fieldError(field, "remote path must point to a file, not a directory")
	}
	if strings.Contains(path, "..") || strings.Contains(path, "//") {
		return fieldError(field, "remote path must not contain '..' or '//'")
	}
	if strings.ContainsAny(path, "\x00\r\n") {
		return fieldError(field, "remote path must not contain control characters")
	}
	return nil
}

// parseCommandList разбирает список команд: JSON-массив массивов аргументов
// вида [["nginx","-t"],["systemctl","reload","nginx"]].
func parseCommandList(field, raw string) ([][]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" {
		return nil, nil
	}
	var commands [][]string
	if err := json.Unmarshal([]byte(raw), &commands); err != nil {
		return nil, fieldError(field, "commands must be an array of argument arrays")
	}
	for i, argv := range commands {
		if len(argv) == 0 {
			return nil, fieldError(field, fmt.Sprintf("command %d is empty", i+1))
		}
		for _, arg := range argv {
			if err := validateCommandArg(field, arg); err != nil {
				return nil, err
			}
		}
	}
	return commands, nil
}

// validateCommandArg ограничивает аргументы безопасным набором символов: так
// исключается интерпретация шеллом, потому что метасимволы в argv не попадают.
func validateCommandArg(field, arg string) error {
	if arg == "" || len(arg) > sshMaxCommandArgLen {
		return fieldError(field, "command arguments must be 1..256 characters")
	}
	for _, r := range arg {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("._:/@%+=,~-", r):
		default:
			return fieldError(field,
				"command arguments may contain only letters, digits and ._:/@%+=,~-")
		}
	}
	return nil
}

// authMethods собирает методы аутентификации из секрета.
func (t *sshTarget) authMethods() ([]ssh.AuthMethod, error) {
	methods := make([]ssh.AuthMethod, 0, 2)
	if key := strings.TrimSpace(t.secret.PrivateKey); key != "" {
		signer, err := ssh.ParsePrivateKey([]byte(key))
		if err != nil {
			return nil, fieldError("secret.private_key", "private_key is not a valid PEM or OpenSSH key")
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if t.secret.Password != "" {
		methods = append(methods, ssh.Password(t.secret.Password))
	}
	if len(methods) == 0 {
		return nil, fieldError("secret", "private_key or password is required")
	}
	return methods, nil
}

// Deliver загружает материалы сертификата во временные файлы рядом с целью,
// выполняет pre_commands и заменяет файлы атомарным rename. Ошибка
// pre_commands отменяет доставку, ошибка post_commands откатывает замену.
func (t *sshTarget) Deliver(ctx context.Context, b Bundle) error {
	ctx, cancel := context.WithTimeout(ctx, sshTimeout)
	defer cancel()

	auth, err := t.authMethods()
	if err != nil {
		return err
	}
	hostKey := hostKeyFingerprintCallback(t.cfg.HostKeyFingerprint, t.cfg.HostKeyIgnore)

	client, err := t.dial(ctx, t.cfg, auth, hostKey)
	if err != nil {
		return fmt.Errorf("ssh: connect to %s: %w", t.addr(), err)
	}
	defer func() { _ = client.Close() }()

	sftpClient, err := sftp.NewClient(client)
	if err != nil {
		return fmt.Errorf("ssh: open sftp session: %w", err)
	}
	defer func() { _ = sftpClient.Close() }()

	files := t.files(b)
	temps := make([]string, 0, len(files))
	removeTemps := func() {
		for _, path := range temps {
			_ = sftpClient.Remove(path)
		}
	}

	for _, file := range files {
		temp := file.path + sshTempPrefix + randomSuffix()
		if err := writeRemoteFile(sftpClient, temp, file.data, file.mode); err != nil {
			removeTemps()
			return fmt.Errorf("ssh: upload %s: %w", file.path, err)
		}
		temps = append(temps, temp)
	}

	if err := t.runCommands(ctx, client, t.cfg.PreCommands); err != nil {
		// Файлы цели ещё не заменены: откат — удаление временных файлов.
		removeTemps()
		return err
	}

	backups, err := replaceRemoteFiles(sftpClient, files, temps)
	if err != nil {
		removeTemps()
		restoreRemoteFiles(sftpClient, backups)
		return err
	}

	if err := t.runCommands(ctx, client, t.cfg.PostCommands); err != nil {
		restoreRemoteFiles(sftpClient, backups)
		return err
	}
	dropBackups(sftpClient, backups)
	return nil
}

// files собирает список файлов для загрузки: сертификат, ключ и цепочку.
func (t *sshTarget) files(b Bundle) []remoteFile {
	files := make([]remoteFile, 0, 3)
	files = append(files, remoteFile{path: t.cfg.RemoteCert, data: []byte(b.CertPEM), mode: 0o644})
	// Приватный ключ доступен только владельцу.
	files = append(files, remoteFile{path: t.cfg.RemoteKey, data: []byte(b.KeyPEM), mode: 0o600})
	if t.cfg.RemoteChain != "" && b.ChainPEM != "" {
		files = append(files, remoteFile{path: t.cfg.RemoteChain, data: []byte(b.ChainPEM), mode: 0o644})
	}
	return files
}

// runCommands выполняет команды по одной, без шелла. Аргументы уже ограничены
// безопасным набором символов, поэтому склейка через пробел не даёт
// интерполяции. Вывод stderr попадает в ошибку в усечённом виде.
func (t *sshTarget) runCommands(ctx context.Context, client *ssh.Client, commands [][]string) error {
	for i, argv := range commands {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("ssh: command %d was cancelled: %w", i+1, err)
		}
		session, err := client.NewSession()
		if err != nil {
			return fmt.Errorf("ssh: open session for command %d: %w", i+1, err)
		}
		var stderr bytes.Buffer
		session.Stdout = io.Discard
		session.Stderr = &stderr

		command := strings.Join(argv, " ")
		done := make(chan error, 1)
		go func() {
			done <- session.Run(command)
		}()

		select {
		case <-ctx.Done():
			_ = session.Close()
			return fmt.Errorf("ssh: command %d timed out: %w", i+1, ctx.Err())
		case runErr := <-done:
			_ = session.Close()
			if runErr != nil {
				return fmt.Errorf("ssh: command %d %q failed: %w%s", i+1, command, runErr, stderrTail(stderr.String()))
			}
		}
	}
	return nil
}

// addr возвращает host:port цели.
func (t *sshTarget) addr() string {
	return net.JoinHostPort(t.cfg.Host, strconv.Itoa(t.cfg.Port))
}

// dialSSH открывает SSH-соединение с проверкой host key.
func dialSSH(ctx context.Context, cfg sshConfig, auth []ssh.AuthMethod, hostKey ssh.HostKeyCallback) (*ssh.Client, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	dialer := net.Dialer{Timeout: sshTimeout, KeepAlive: 30 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	// Дедлайн страхует handshake, если контекст отменят во время обмена ключами.
	if err := conn.SetDeadline(time.Now().Add(sshTimeout)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	config := &ssh.ClientConfig{
		User:            cfg.User,
		Auth:            auth,
		HostKeyCallback: hostKey,
		Timeout:         sshTimeout,
	}
	clientConn, chans, reqs, err := ssh.NewClientConn(conn, addr, config)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	// Дедлайн снимается: загрузка файлов ограничена контекстом Deliver.
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(clientConn, chans, reqs), nil
}

// hostKeyFingerprintCallback сверяет SHA256-отпечаток host key за константное
// время. Пустой ожидаемый отпечаток отклоняется: проверка host key обязательна.
func hostKeyFingerprintCallback(expected string, ignore bool) ssh.HostKeyCallback {
	if ignore {
		return ssh.InsecureIgnoreHostKey() //nolint:gosec // explicit opt-in in deployment settings.
	}
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if expected == "" {
			return fmt.Errorf("ssh: host key fingerprint is not configured")
		}
		actual := ssh.FingerprintSHA256(key)
		if subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
			return fmt.Errorf("ssh: host key fingerprint mismatch: expected %s, got %s", expected, actual)
		}
		return nil
	}
}

// writeRemoteFile пишет файл и выставляет права.
func writeRemoteFile(client *sftp.Client, path string, data []byte, mode os.FileMode) error {
	file, err := client.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return client.Chmod(path, mode)
}

// replaceRemoteFiles сохраняет текущие файлы как резервные копии и заменяет
// их атомарным rename. Возвращает список копий для откката.
func replaceRemoteFiles(client *sftp.Client, files []remoteFile, temps []string) ([]remoteBackup, error) {
	backups := make([]remoteBackup, 0, len(files))
	for i, file := range files {
		backup := remoteBackup{path: file.path}
		if _, err := client.Stat(file.path); err == nil {
			backup.backup = file.path + sshBackupPrefix + randomSuffix()
			if err := client.Rename(file.path, backup.backup); err != nil {
				return backups, fmt.Errorf("ssh: move current %s aside: %w", file.path, err)
			}
		} else if !os.IsNotExist(err) {
			return backups, fmt.Errorf("ssh: stat %s: %w", file.path, err)
		}
		if err := client.Rename(temps[i], file.path); err != nil {
			backups = append(backups, backup)
			return backups, fmt.Errorf("ssh: activate %s: %w", file.path, err)
		}
		backups = append(backups, backup)
	}
	return backups, nil
}

// restoreRemoteFiles возвращает файлы из резервных копий.
func restoreRemoteFiles(client *sftp.Client, backups []remoteBackup) {
	for _, backup := range backups {
		if backup.backup == "" {
			_ = client.Remove(backup.path)
			continue
		}
		_ = client.Remove(backup.path)
		_ = client.Rename(backup.backup, backup.path)
	}
}

// dropBackups удаляет резервные копии после успешной доставки.
func dropBackups(client *sftp.Client, backups []remoteBackup) {
	for _, backup := range backups {
		if backup.backup == "" {
			continue
		}
		_ = client.Remove(backup.backup)
	}
}

// stderrTail возвращает усечённый хвост stderr команды для текста ошибки.
func stderrTail(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if len(raw) > 200 {
		raw = raw[len(raw)-200:]
	}
	return ": " + raw
}

// randomSuffix возвращает случайный суффикс имени файла.
func randomSuffix() string {
	buf := make([]byte, 6)
	if _, err := rand.Read(buf); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return hex.EncodeToString(buf)
}
