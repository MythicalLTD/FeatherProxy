//go:build linux

package firewall

import (
	"fmt"
	"strings"
	"sync"

	"github.com/coreos/go-iptables/iptables"
)

// Manager writes plans into iptables.
type Manager struct {
	mu  sync.Mutex
	ipt *iptables.IPTables
	gen int
}

// NewManager connects to iptables (whichever backend the host uses).
func NewManager() (*Manager, error) {
	ipt, err := iptables.NewWithProtocol(iptables.ProtocolIPv4)
	if err != nil {
		return nil, err
	}
	m := &Manager{ipt: ipt}
	// Pick up where a previous run left off: the generation that is hooked
	// in becomes the current one.
	if rules, err := ipt.List("filter", HookChain); err == nil {
		for _, r := range rules {
			if strings.Contains(r, "-j "+ChainName(1)) {
				m.gen = 1
			}
		}
	}
	return m, nil
}

// Apply builds the plan into the idle generation, hooks it in and removes
// the previous generation.
func (m *Manager) Apply(p Plan) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := m.ensureHookChain(); err != nil {
		return err
	}
	next := m.gen + 1
	main := ChainName(next)
	chains, order := Build(main, p)
	m.dropGeneration(main)
	// Create policy chains first so the main chain can jump to them.
	for i := len(order) - 1; i >= 0; i-- {
		c := order[i]
		if err := m.ipt.NewChain("filter", c); err != nil {
			return fmt.Errorf("create chain %s: %w", c, err)
		}
		for _, args := range chains[c] {
			if err := m.ipt.Append("filter", c, args...); err != nil {
				return fmt.Errorf("chain %s: %v: %w", c, args, err)
			}
		}
	}
	if err := m.ipt.Insert("filter", HookChain, 1, "-j", main); err != nil {
		return fmt.Errorf("hook %s: %w", main, err)
	}
	old := ChainName(m.gen)
	_ = m.ipt.DeleteIfExists("filter", HookChain, "-j", old)
	m.dropGeneration(old)
	m.gen = next
	return nil
}

// ensureHookChain makes sure DOCKER-USER exists and FORWARD jumps to it, so
// the rules work even on a host where Docker has not created it yet.
func (m *Manager) ensureHookChain() error {
	exists, err := m.ipt.ChainExists("filter", HookChain)
	if err != nil {
		return err
	}
	if !exists {
		if err := m.ipt.NewChain("filter", HookChain); err != nil {
			return err
		}
		if err := m.ipt.Append("filter", HookChain, "-j", "RETURN"); err != nil {
			return err
		}
	}
	ok, err := m.ipt.Exists("filter", "FORWARD", "-j", HookChain)
	if err != nil {
		return err
	}
	if !ok {
		return m.ipt.Insert("filter", "FORWARD", 1, "-j", HookChain)
	}
	return nil
}

// dropGeneration removes a main chain and its policy chains.
func (m *Manager) dropGeneration(main string) {
	chains, err := m.ipt.ListChains("filter")
	if err != nil {
		return
	}
	_ = m.ipt.DeleteIfExists("filter", HookChain, "-j", main)
	for _, c := range chains {
		if c == main {
			_ = m.ipt.ClearAndDeleteChain("filter", c)
		}
	}
	for _, c := range chains {
		if strings.HasPrefix(c, main+"-") {
			_ = m.ipt.ClearAndDeleteChain("filter", c)
		}
	}
}

// Close removes every FeatherProxy rule.
func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dropGeneration(ChainName(0))
	m.dropGeneration(ChainName(1))
	return nil
}
