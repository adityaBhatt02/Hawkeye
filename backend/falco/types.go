package falco

type FalcoAlert struct {
	Hostname     string         `json:"hostname"`
	Output       string         `json:"output"`
	Priority     string         `json:"priority"`
	Rule         string         `json:"rule"`
	Source       string         `json:"source"`
	Tags         []string       `json:"tags"`
	Time         string         `json:"time"`
	OutputFields map[string]any `json:"output_fields"`
}

func (a *FalcoAlert) ContainerID() string {
	val, ok := a.OutputFields["container.id"]
	if !ok {
		return ""
	}
	str, _ := val.(string)
	return str
}

func (a *FalcoAlert) ContainerImage() string {
	val, ok := a.OutputFields["container.name"]
	if !ok {
		return ""
	}
	str, _ := val.(string)
	return str
}

func (a *FalcoAlert) ProcessName() string {
	val, ok := a.OutputFields["proc.name"]
	if !ok {
		return ""
	}
	str, _ := val.(string)
	return str
}

func (a *FalcoAlert) UserName() string {
	val, ok := a.OutputFields["user.name"]
	if !ok {
		return ""
	}
	str, _ := val.(string)
	return str
}

type CorrelatedAlert struct {
	ID                string   `json:"id"`
	AssetID           string   `json:"asset_id"`
	AssetName         string   `json:"asset_name"`
	ContainerID       string   `json:"container_id"`
	ContainerImage    string   `json:"container_image"`
	Rule              string   `json:"rule"`
	Priority          string   `json:"priority"`
	ProcessName       string   `json:"process_name"`
	UserName          string   `json:"user_name"`
	IsCorrelated      bool     `json:"is_correlated"`
	CorrelationReason string   `json:"correlation_reason"`
	Severity          string   `json:"severity"`
	Timestamp         string   `json:"timestamp"`
	RelatedCVEs       []string `json:"related_cves"`
}
