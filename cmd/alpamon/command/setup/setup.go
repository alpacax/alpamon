package setup

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"text/template"

	"github.com/alpacax/alpamon/v2/pkg/migrate"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// PrepareAgentDirectories lets the Windows agent select its store without
// importing the database into plugins that use SetupCmd.
var PrepareAgentDirectories func() error

var (
	name             string
	configTarget     string
	templateFilePath string
)

type ConfigData struct {
	URL    string
	ID     string
	Key    string
	Verify string
	CACert string
	Debug  string
}

func SetConfigPaths(serviceName string) {
	name = serviceName
	configTarget = filepath.Join(utils.ConfigDir(), fmt.Sprintf("%s.conf", name))
	templateFilePath = filepath.Join(utils.ConfigDir(), fmt.Sprintf("%s.config.tmpl", name))
	// Refresh the help string with the resolved service name. SetupCmd.Short
	// is computed at package-init time, when `name` is still empty—without
	// this refresh, `<binary> --help` would show "Setup and configure the ."
	SetupCmd.Short = fmt.Sprintf("Setup and configure the %s.", name)
}

var SetupCmd = &cobra.Command{
	Use:   "setup",
	Short: fmt.Sprintf("Setup and configure the %s.", name),
	RunE: func(cmd *cobra.Command, args []string) error {
		fmt.Printf("Starting %s setup...\n", name)

		release, err := utils.PinConfigFiles(true, configTarget)
		if err != nil {
			return err
		}
		defer release()
		var isOverwrite bool
		configExists := fileExists(configTarget)

		if configExists {
			fmt.Println("A configuration file already exists at:", configTarget)
			fmt.Println("When setting up non-interactively, the existing configuration file will be used.")

			if !term.IsTerminal(int(os.Stdin.Fd())) {
				return nil
			}

			isOverwrite = promptForBool("Do you want to overwrite it with a new configuration? (y/n): ")
			if !isOverwrite {
				fmt.Println("Keeping the existing configuration file. Skipping configuration update.")
				return nil
			}
		}

		releaseTemplate, err := utils.PinConfigFiles(true, templateFilePath)
		if err != nil {
			return err
		}
		defer releaseTemplate()
		fmt.Println("Applying a new configuration automatically...")

		if utils.HasSystemd() {
			output, err := exec.Command("systemd-tmpfiles", "--create").CombinedOutput()
			if err != nil {
				return fmt.Errorf("%w\n%s", err, string(output))
			}
		} else if PrepareAgentDirectories != nil {
			if err := PrepareAgentDirectories(); err != nil {
				return fmt.Errorf("failed to prepare installation: %w", err)
			}
		} else if runtime.GOOS != "windows" || !configExists {
			if err := utils.EnsureDirectories(); err != nil {
				return fmt.Errorf("failed to create directories: %w", err)
			}
		}

		err = writeConfig()
		if err != nil {
			return err
		}

		fmt.Println("Configuration file successfully updated.")
		return nil
	},
}

func writeConfig() error {
	tmplData, err := os.ReadFile(templateFilePath)
	if err != nil {
		return fmt.Errorf("failed to read template config (%s): %w", templateFilePath, err)
	}

	tmpl, err := template.New(fmt.Sprintf("%s.conf", name)).Parse(string(tmplData))
	if err != nil {
		return fmt.Errorf("failed to parse template: %w", err)
	}

	configData := ConfigData{
		URL:    utils.GetEnvOrDefault("ALPACON_URL", ""),
		ID:     utils.GetEnvOrDefault("PLUGIN_ID", ""),
		Key:    utils.GetEnvOrDefault("PLUGIN_KEY", ""),
		Verify: utils.GetEnvOrDefault("ALPACON_SSL_VERIFY", "true"),
		CACert: utils.GetEnvOrDefault("ALPACON_CA_CERT", ""),
		Debug:  utils.GetEnvOrDefault("PLUGIN_DEBUG", "true"),
	}

	if configData.URL == "" || configData.ID == "" || configData.Key == "" {
		fmt.Println("Notice: Environment variables not set. Skipping config generation.")
		fmt.Println("Please run 'sudo alpamon register' to complete the registration.")
		return nil
	}

	if runtime.GOOS != "windows" {
		if err := os.MkdirAll(filepath.Dir(configTarget), 0755); err != nil {
			return fmt.Errorf("failed to create config directory: %w", err)
		}
	}
	if err := utils.SecureConfigDir(); err != nil {
		return fmt.Errorf("failed to secure config directory: %w", err)
	}

	var content bytes.Buffer
	if err := tmpl.Execute(&content, configData); err != nil {
		return fmt.Errorf("failed to execute template: %w", err)
	}
	// The file holds the agent's key, so only its owner may read it.
	if err := migrate.WriteConfAtomic(configTarget, content.Bytes(), 0o600); err != nil {
		return fmt.Errorf("failed to write target config file: %w", err)
	}

	return nil
}

func promptForBool(prompt string) bool {
	fmt.Print(prompt)
	reader := bufio.NewReader(os.Stdin)
	input, err := reader.ReadString('\n')
	if err != nil {
		return false
	}
	input = strings.TrimSpace(strings.ToLower(input))
	return input == "y" || input == "yes"
}

func fileExists(path string) bool {
	fileInfo, err := os.Stat(path)
	if err != nil {
		return false
	}
	return fileInfo.Size() > 0
}
