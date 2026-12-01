package config

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

type Config struct {
	App struct {
		Name    string `yaml:"name"`
		Version string `yaml:"version"`
		Env     string `yaml:"env"`
	} `yaml:"app"`
	Server struct {
		Host string `yaml:"host"`
		Port int    `yaml:"port"`
		TLS  bool   `yaml:"tls"`
		Cert string `yaml:"tls_cert"`
		Key  string `yaml:"tls_key"`
	} `yaml:"server"`
	Database struct {
		Path    string `yaml:"path"`
		MaxOpen int    `yaml:"max_open_conn"`
		MaxIdle int    `yaml:"max_idle_conn"`
	} `yaml:"database"`
	Log struct {
		Level  string `yaml:"level"`
		Format string `yaml:"format"`
	} `yaml:"log"`
	Security struct {
		SessionMinutes int `yaml:"session_timeout_minutes"`
	} `yaml:"security"`
}

func Defaults() *Config {
	c := &Config{}
	c.App.Name, c.App.Version, c.App.Env = "NOOR", "0.1.0", "development"
	c.Server.Host, c.Server.Port, c.Server.TLS = "127.0.0.1", 7777, false
	c.Server.Cert, c.Server.Key = "certs/server.crt", "certs/server.key"
	c.Database.Path, c.Database.MaxOpen, c.Database.MaxIdle = "~/.noor/server.db", 5, 2
	c.Log.Level, c.Log.Format = "info", "text"
	c.Security.SessionMinutes = 60
	return c
}

func Load(path string) (*Config, error) {
	c := Defaults()
	if path == "" {
		return c, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return c, nil
		}
		return nil, fmt.Errorf("read config: %w", err)
	}
	if err := yaml.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if c.Server.Port < 1 || c.Server.Port > 65535 {
		return nil, fmt.Errorf("server.port must be between 1 and 65535")
	}
	if c.Database.MaxOpen < 1 {
		c.Database.MaxOpen = 5
	}
	if c.Database.MaxIdle < 0 {
		c.Database.MaxIdle = 0
	}
	if c.Security.SessionMinutes < 1 {
		c.Security.SessionMinutes = 60
	}
	return c, nil
}

func ExpandPath(p string) (string, error) {
	if p == "" || p[0] != '~' {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	if p == "~" {
		return home, nil
	}
	if len(p) > 1 && p[1] == '/' {
		return filepath.Join(home, p[2:]), nil
	}
	return p, nil
}
