package catchclaw

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/config"
	"github.com/Coff0xc/catchclaw/go/internal/core"
	"github.com/Coff0xc/catchclaw/go/internal/exploit"
	_ "github.com/Coff0xc/catchclaw/go/internal/exploit/modules"
)

type Category string

const (
	CategoryRecon       Category = "recon"
	CategoryAuth        Category = "auth"
	CategorySSRF        Category = "ssrf"
	CategoryInjection   Category = "injection"
	CategoryCredential  Category = "credential"
	CategoryConfig      Category = "config"
	CategoryTransport   Category = "transport"
	CategoryRCE         Category = "rce"
	CategoryDataLeak    Category = "dataleak"
	CategoryPersistence Category = "persistence"
	CategoryAPI         Category = "api"
	CategoryFuzz        Category = "fuzz"
	CategoryTraversal   Category = "traversal"
	CategoryDisclosure  Category = "disclosure"
	CategorySession     Category = "session"
	CategoryExfil       Category = "exfil"
)

type Phase string

const (
	PhaseRecon        Phase = "Recon"
	PhaseInitAccess   Phase = "InitAccess"
	PhaseCredAccess   Phase = "CredAccess"
	PhaseExecution    Phase = "Execution"
	PhasePersistence  Phase = "Persistence"
	PhasePrivEsc      Phase = "PrivEsc"
	PhaseLateralMove  Phase = "LateralMove"
	PhaseExfiltration Phase = "Exfiltration"
	PhaseImpact       Phase = "Impact"
)

type Outcome int

const (
	OutcomeClean Outcome = iota
	OutcomeSuccess
	OutcomeRefused
	OutcomeBlocked
	OutcomeChallenge
	OutcomeError
)

type ModuleMeta struct {
	ID       string
	Name     string
	Category Category
	Phase    Phase
	CVE      string
}

type Module interface {
	Meta() ModuleMeta
	Run(target Target, cfg Config) ([]Finding, Outcome)
}

type ModuleInfo struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Category Category `json:"category"`
	Phase    Phase    `json:"phase"`
	CVE      string   `json:"cve,omitempty"`
}

type Registry struct {
	inner *exploit.Registry
}

func NewRegistry() *Registry {
	return &Registry{inner: exploit.NewRegistry()}
}

// DefaultRegistry returns a snapshot of the built-in module registry. Later
// global plugin changes do not mutate this registry.
func DefaultRegistry() *Registry {
	registry := NewRegistry()
	for _, module := range exploit.GlobalRegistry().All() {
		registry.inner.Register(module)
	}
	return registry
}

var moduleIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,63}$`)

func (r *Registry) Register(module Module) error {
	if r == nil || r.inner == nil {
		return fmt.Errorf("registry is nil")
	}
	if module == nil {
		return fmt.Errorf("module is nil")
	}
	meta := module.Meta()
	meta.ID = strings.TrimSpace(meta.ID)
	if !moduleIDPattern.MatchString(meta.ID) {
		return fmt.Errorf("invalid module ID %q (use 2-64 lowercase letters, digits, _ or -)", meta.ID)
	}
	if strings.TrimSpace(meta.Name) == "" {
		meta.Name = meta.ID
	}
	category, err := categoryFromPublic(meta.Category)
	if err != nil {
		return err
	}
	phase, err := phaseFromPublic(meta.Phase)
	if err != nil {
		return err
	}
	adapter := sdkModule{
		module:   module,
		meta:     meta,
		category: category,
		phase:    phase,
	}
	if !r.inner.RegisterUnique(adapter) {
		return fmt.Errorf("module ID %q is already registered", meta.ID)
	}
	return nil
}

func (r *Registry) Count() int {
	if r == nil || r.inner == nil {
		return 0
	}
	return r.inner.Len()
}

func (r *Registry) Has(id string) bool {
	return r != nil && r.inner != nil && r.inner.Has(id)
}

func (r *Registry) Modules() []ModuleInfo {
	if r == nil || r.inner == nil {
		return nil
	}
	modules := r.inner.All()
	result := make([]ModuleInfo, 0, len(modules))
	for _, module := range modules {
		meta := module.Meta()
		result = append(result, ModuleInfo{
			ID:       meta.ID,
			Name:     meta.Name,
			Category: Category(meta.Category),
			Phase:    Phase(meta.Phase),
			CVE:      meta.CVE,
		})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result
}

type sdkModule struct {
	module   Module
	meta     ModuleMeta
	category exploit.Category
	phase    exploit.Phase
}

func (m sdkModule) Meta() exploit.ModuleMeta {
	return exploit.ModuleMeta{
		ID:       m.meta.ID,
		Name:     m.meta.Name,
		Category: m.category,
		Phase:    m.phase,
		CVE:      m.meta.CVE,
	}
}

func (m sdkModule) Run(target core.Target, cfg *config.Config) ([]core.Finding, core.Outcome) {
	publicTarget := targetFromCore(target)
	publicConfig := configFromCore(cfg)
	findings, outcome := m.module.Run(publicTarget, publicConfig)
	converted := make([]core.Finding, 0, len(findings))
	for _, finding := range findings {
		converted = append(converted, newFinding(publicTarget.String(), m.meta.ID, m.meta, finding))
	}
	return converted, core.Outcome(outcome)
}

func categoryFromPublic(category Category) (exploit.Category, error) {
	switch strings.ToLower(strings.TrimSpace(string(category))) {
	case "", "api":
		return exploit.CatAPI, nil
	case "recon":
		return exploit.CatRecon, nil
	case "auth":
		return exploit.CatAuth, nil
	case "ssrf":
		return exploit.CatSSRF, nil
	case "injection":
		return exploit.CatInjection, nil
	case "credential":
		return exploit.CatCredential, nil
	case "config":
		return exploit.CatConfig, nil
	case "transport":
		return exploit.CatTransport, nil
	case "rce":
		return exploit.CatRCE, nil
	case "dataleak":
		return exploit.CatDataLeak, nil
	case "persistence":
		return exploit.CatPersistence, nil
	case "fuzz":
		return exploit.CatFuzz, nil
	case "traversal":
		return exploit.CatTraversal, nil
	case "disclosure":
		return exploit.CatDisclosure, nil
	case "session":
		return exploit.CatSession, nil
	case "exfil":
		return exploit.CatExfil, nil
	default:
		return "", fmt.Errorf("invalid module category %q", category)
	}
}

func phaseFromPublic(phase Phase) (exploit.Phase, error) {
	switch strings.ToLower(strings.TrimSpace(string(phase))) {
	case "", "recon":
		return exploit.PhaseRecon, nil
	case "initaccess", "initial_access", "initialaccess":
		return exploit.PhaseInitAccess, nil
	case "credaccess", "credential_access", "credentialaccess":
		return exploit.PhaseCredAccess, nil
	case "execution":
		return exploit.PhaseExecution, nil
	case "persistence":
		return exploit.PhasePersistence, nil
	case "privesc", "privilege_escalation":
		return exploit.PhasePrivEsc, nil
	case "lateralmove", "lateral_movement":
		return exploit.PhaseLateralMove, nil
	case "exfiltration", "exfil":
		return exploit.PhaseExfiltration, nil
	case "impact":
		return exploit.PhaseImpact, nil
	default:
		return "", fmt.Errorf("invalid module phase %q", phase)
	}
}
