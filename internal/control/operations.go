package control

// DaemonOperations defines all actions served over the local root-only control socket.
type DaemonOperations interface {
	Status() (StatusResponse, error)
	ListClients() ([]ClientSummary, error)
	CreateClient(req CreateClientRequest) (ClientSummary, error)
	DeleteClient(id string) error
	ListPolicies() ([]PolicyItem, error)
	TogglePolicy(req TogglePolicyRequest) (PolicyItem, error)
	FlushCache() error
	StartBenchmark() (bool, error)
	GetSettings() (SettingsSummary, error)
	RotateAPIKey(req TOTPAuthRequest) (string, error)
	SetPanelPort(port int) error
	ClearLockouts(ip string) error
	ChangeAdmin(req ChangeAdminRequest) error
	EmergencyResetAdmin(req ResetAdminRequest) error
}
