// Package agent реализует pull-агент CMS: забирает бандл сертификата,
// проверяет его, атомарно применяет файлы и сообщает статус на сервер.
package agent

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Форматы бандла, поддерживаемые агентом.
const (
	FormatPEM = "pem"
	FormatPFX = "pfx"
	FormatJKS = "jks"

	defaultInterval = 6 * time.Hour
	minInterval     = 10 * time.Second
)

// Config — JSON-конфигурация агента. Reload-команды задаются только локально и
// никогда не принимаются с сервера.
type Config struct {
	Server        string   `json:"server"`
	Token         string   `json:"token"`
	DeploymentID  string   `json:"deployment_id"`
	Format        string   `json:"format"`
	CertPath      string   `json:"cert_path"`
	KeyPath       string   `json:"key_path"`
	ChainPath     string   `json:"chain_path"`
	PasswordFile  string   `json:"password_file"`
	PreCommand    []string `json:"pre_command"`
	ReloadCommand []string `json:"reload_command"`
	Interval      string   `json:"interval"`
	StatePath     string   `json:"state_path"`
	// ExpectedDNS — необязательное имя, которое обязано быть в SAN.
	ExpectedDNS string `json:"expected_dns"`
}

// LoadConfig читает и валидирует JSON-конфигурацию.
func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse config: %w", err)
	}
	if err := cfg.Normalize(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Normalize проверяет обязательные поля и подставляет значения по умолчанию.
func (c *Config) Normalize() error {
	c.Server = strings.TrimRight(strings.TrimSpace(c.Server), "/")
	if c.Server == "" {
		return fmt.Errorf("config: server is required")
	}
	parsed, err := url.Parse(c.Server)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return fmt.Errorf("config: server must be an http(s) URL")
	}
	c.Token = strings.TrimSpace(c.Token)
	if c.Token == "" {
		return fmt.Errorf("config: token is required")
	}
	c.DeploymentID = strings.TrimSpace(c.DeploymentID)
	if _, err := uuid.Parse(c.DeploymentID); err != nil {
		return fmt.Errorf("config: deployment_id must be a valid UUID")
	}

	c.Format = strings.ToLower(strings.TrimSpace(c.Format))
	if c.Format == "" {
		c.Format = FormatPEM
	}
	switch c.Format {
	case FormatPEM, FormatPFX, FormatJKS:
	default:
		return fmt.Errorf("config: format must be one of pem, pfx, jks")
	}

	c.CertPath = strings.TrimSpace(c.CertPath)
	if c.CertPath == "" {
		return fmt.Errorf("config: cert_path is required")
	}
	c.KeyPath = strings.TrimSpace(c.KeyPath)
	if c.Format == FormatPEM && c.KeyPath == "" {
		return fmt.Errorf("config: key_path is required for pem")
	}
	c.ChainPath = strings.TrimSpace(c.ChainPath)
	c.PasswordFile = strings.TrimSpace(c.PasswordFile)
	if c.Format == FormatPFX || c.Format == FormatJKS {
		if c.PasswordFile == "" {
			return fmt.Errorf("config: password_file is required for %s", c.Format)
		}
	}
	c.ExpectedDNS = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(c.ExpectedDNS), "."))

	c.StatePath = strings.TrimSpace(c.StatePath)
	if c.StatePath == "" {
		c.StatePath = "state.json"
	}

	c.Interval = strings.TrimSpace(c.Interval)
	if c.Interval == "" {
		c.Interval = defaultInterval.String()
	}
	interval, err := time.ParseDuration(c.Interval)
	if err != nil || interval < minInterval {
		return fmt.Errorf("config: interval must be a duration of at least %s", minInterval)
	}
	return nil
}

// interval парсит проверенный интервал.
func (c Config) interval() time.Duration {
	interval, err := time.ParseDuration(c.Interval)
	if err != nil || interval < minInterval {
		return defaultInterval
	}
	return interval
}
