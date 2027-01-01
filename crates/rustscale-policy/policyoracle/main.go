// Command policyoracle answers what Headscale's policy engine makes of a
// policy in a tailnet, for tests that compare it with rustscale's.
//
// It reads one question per line from standard input, as JSON, and writes
// one line of JSON with the answer to each.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"

	"github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/rs/zerolog"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
)

type question struct {
	Policy string `json:"policy"`
	Users  []user `json:"users"`
	Nodes  []node `json:"nodes"`
}

type user struct {
	ID    uint   `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
}

type node struct {
	ID uint64 `json:"id"`
	// User is the owner's id, or 0 for a tagged node.
	User uint       `json:"user"`
	Tags []string   `json:"tags"`
	IPv4 netip.Addr `json:"ipv4"`
	IPv6 netip.Addr `json:"ipv6"`
	// Routes the node advertises and is approved for.
	Routes []netip.Prefix `json:"routes"`
}

type answer struct {
	// Refused is why the policy was not accepted.
	Refused string `json:"refused,omitempty"`
	// Filters is the packet filter each node is sent.
	Filters map[types.NodeID][]tailcfg.FilterRule `json:"filters,omitempty"`
	// Peers is the nodes each node is told about.
	Peers map[types.NodeID][]types.NodeID `json:"peers,omitempty"`
}

func ask(q question) (answer, error) {
	users := make(types.Users, len(q.Users))
	for i, u := range q.Users {
		users[i] = types.User{Model: gorm.Model{ID: u.ID}, Name: u.Name, Email: u.Email}
	}

	nodes := make(types.Nodes, len(q.Nodes))
	for i, n := range q.Nodes {
		nodes[i] = &types.Node{
			ID:             types.NodeID(n.ID),
			GivenName:      fmt.Sprintf("node-%d", n.ID),
			IPv4:           &n.IPv4,
			IPv6:           &n.IPv6,
			Tags:           n.Tags,
			Hostinfo:       &tailcfg.Hostinfo{RoutableIPs: n.Routes},
			ApprovedRoutes: n.Routes,
		}
		for j := range users {
			if users[j].ID == n.User {
				nodes[i].User = &users[j]
				nodes[i].UserID = &users[j].ID
			}
		}
	}

	pm, err := v2.NewPolicyManager([]byte(q.Policy), users, nodes.ViewSlice())
	if err != nil {
		return answer{Refused: err.Error()}, nil
	}

	a := answer{
		Filters: make(map[types.NodeID][]tailcfg.FilterRule),
		Peers:   pm.BuildPeerMap(nodes.ViewSlice()),
	}
	for _, n := range nodes {
		a.Filters[n.ID], err = pm.FilterForNode(n.View())
		if err != nil {
			return answer{}, fmt.Errorf("filter of node %d: %w", n.ID, err)
		}
	}

	return a, nil
}

func run() error {
	zerolog.SetGlobalLevel(zerolog.Disabled)

	in := json.NewDecoder(bufio.NewReader(os.Stdin))
	out := json.NewEncoder(os.Stdout)

	for in.More() {
		var q question

		err := in.Decode(&q)
		if err != nil {
			return fmt.Errorf("reading a question: %w", err)
		}

		a, err := ask(q)
		if err != nil {
			return err
		}

		err = out.Encode(a)
		if err != nil {
			return fmt.Errorf("writing an answer: %w", err)
		}
	}

	return nil
}

func main() {
	err := run()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
