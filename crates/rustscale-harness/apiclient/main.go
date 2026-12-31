// Command apiclient calls a control server's API v2 through Tailscale's
// own Go client, the library Tailscale's Kubernetes operator and
// Terraform provider are built on, so that the harness tests the API as
// those programs use it. It authenticates as an OAuth client, or with a
// person's access token, and prints what the API answered as JSON.
//
//	API_URL, OAUTH_CLIENT_ID, OAUTH_CLIENT_SECRET   who to call, and as whom
//	API_KEY                                         an access token, instead of the OAuth client
//	OAUTH_SCOPES                                    optional, comma-separated
//
//	apiclient create-key <tag>...
//	apiclient keys | own-keys | get-key <id> | delete-key <id>
//	apiclient users [<role>] | user <id> | set-role <id> <role>
//	apiclient devices | device <id> | delete-device <id>
//	apiclient set-tags <id> <tag>...
//	apiclient routes <id> | set-routes <id> <route>...
//	apiclient dns | set-dns <configuration as JSON> | set-magic-dns on|off
//	apiclient set-nameservers <address>... | set-search-paths <domain>...
//	apiclient split-dns | set-split-dns <domain> <address>...
//	apiclient rename <id> [<name>] | set-key-expiry <id> on|off
//
// A refusal by the API ends the program with status 2 and prints
// {"status": <HTTP status>, "message": ...}.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"tailscale.com/client/tailscale/v2"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: apiclient <command> [arguments]")
		os.Exit(1)
	}
	base, err := url.Parse(os.Getenv("API_URL"))
	if err != nil || base.Host == "" {
		fmt.Fprintln(os.Stderr, "API_URL must be the server's URL")
		os.Exit(1)
	}
	auth := &tailscale.OAuth{
		ClientID:     os.Getenv("OAUTH_CLIENT_ID"),
		ClientSecret: os.Getenv("OAUTH_CLIENT_SECRET"),
	}
	if scopes := os.Getenv("OAUTH_SCOPES"); scopes != "" {
		auth.Scopes = strings.Split(scopes, ",")
	}
	client := &tailscale.Client{BaseURL: base, Auth: auth}
	if token := os.Getenv("API_KEY"); token != "" {
		client = &tailscale.Client{BaseURL: base, APIKey: token}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	result, err := run(ctx, client, os.Args[1], os.Args[2:])
	if err != nil {
		var refused tailscale.APIError
		if errors.As(err, &refused) {
			print(map[string]any{"status": refused.Status, "message": refused.Message})
			os.Exit(2)
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	print(result)
}

func print(value any) {
	out, err := json.Marshal(value)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(string(out))
}

func run(ctx context.Context, client *tailscale.Client, command string, args []string) (any, error) {
	one := func() (string, error) {
		if len(args) < 1 {
			return "", fmt.Errorf("%s takes an id", command)
		}
		return args[0], nil
	}
	switch command {
	case "create-key":
		// As the operator asks for a proxy's key.
		var request tailscale.CreateKeyRequest
		request.Capabilities.Devices.Create.Reusable = false
		request.Capabilities.Devices.Create.Preauthorized = true
		request.Capabilities.Devices.Create.Tags = args
		request.Description = "harness"
		return client.Keys().CreateAuthKey(ctx, request)
	case "keys":
		return client.Keys().List(ctx, true)
	case "own-keys":
		return client.Keys().List(ctx, false)
	case "get-key":
		id, err := one()
		if err != nil {
			return nil, err
		}
		return client.Keys().Get(ctx, id)
	case "delete-key":
		id, err := one()
		if err != nil {
			return nil, err
		}
		return "deleted", client.Keys().Delete(ctx, id)
	case "users":
		var role *tailscale.UserRole
		if len(args) > 0 {
			only := tailscale.UserRole(args[0])
			role = &only
		}
		return client.Users().List(ctx, nil, role)
	case "user":
		id, err := one()
		if err != nil {
			return nil, err
		}
		return client.Users().Get(ctx, id)
	case "set-role":
		if len(args) != 2 {
			return nil, fmt.Errorf("set-role takes an id and a role")
		}
		return "changed", client.Users().SetRole(ctx, args[0], tailscale.UserRole(args[1]))
	case "devices":
		return client.Devices().List(ctx)
	case "device":
		id, err := one()
		if err != nil {
			return nil, err
		}
		return client.Devices().Get(ctx, id)
	case "delete-device":
		id, err := one()
		if err != nil {
			return nil, err
		}
		return "deleted", client.Devices().Delete(ctx, id)
	case "set-tags":
		id, err := one()
		if err != nil {
			return nil, err
		}
		return "tagged", client.Devices().SetTags(ctx, id, args[1:])
	case "authorize", "deauthorize":
		id, err := one()
		if err != nil {
			return nil, err
		}
		return command, client.Devices().SetAuthorized(ctx, id, command == "authorize")
	case "routes":
		id, err := one()
		if err != nil {
			return nil, err
		}
		return client.Devices().SubnetRoutes(ctx, id)
	case "set-routes":
		id, err := one()
		if err != nil {
			return nil, err
		}
		return "set", client.Devices().SetSubnetRoutes(ctx, id, args[1:])
	case "set-key-expiry":
		id, err := one()
		if err != nil {
			return nil, err
		}
		if len(args) != 2 || (args[1] != "on" && args[1] != "off") {
			return nil, errors.New("set-key-expiry takes an id and on or off")
		}
		key := tailscale.DeviceKey{KeyExpiryDisabled: args[1] == "off"}
		return "set", client.Devices().SetKey(ctx, id, key)
	case "rename":
		id, err := one()
		if err != nil {
			return nil, err
		}
		name := ""
		if len(args) > 1 {
			name = args[1]
		}
		return "renamed", client.Devices().SetName(ctx, id, name)
	case "dns":
		return client.DNS().Configuration(ctx)
	case "set-dns":
		text, err := one()
		if err != nil {
			return nil, err
		}
		var configuration tailscale.DNSConfiguration
		if err := json.Unmarshal([]byte(text), &configuration); err != nil {
			return nil, err
		}
		return "set", client.DNS().SetConfiguration(ctx, configuration)
	case "set-magic-dns":
		if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
			return nil, errors.New("set-magic-dns takes on or off")
		}
		return "set", client.DNS().SetPreferences(ctx, tailscale.DNSPreferences{MagicDNS: args[0] == "on"})
	case "set-nameservers":
		return "set", client.DNS().SetNameservers(ctx, args)
	case "set-search-paths":
		return "set", client.DNS().SetSearchPaths(ctx, args)
	case "split-dns":
		return client.DNS().SplitDNS(ctx)
	case "set-split-dns":
		domain, err := one()
		if err != nil {
			return nil, err
		}
		return client.DNS().UpdateSplitDNS(ctx, tailscale.SplitDNSRequest{domain: args[1:]})
	case "settings":
		return client.TailnetSettings().Get(ctx)
	case "set-device-approval":
		value, err := one()
		if err != nil {
			return nil, err
		}
		on := value == "true"
		return "set", client.TailnetSettings().Update(ctx, tailscale.UpdateTailnetSettingsRequest{DevicesApprovalOn: &on})
	default:
		return nil, fmt.Errorf("unknown command %q", command)
	}
}
