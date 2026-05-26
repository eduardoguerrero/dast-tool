package result

import "time"

type Severity string

const (
	Critical      Severity = "critical"
	High          Severity = "high"
	Medium        Severity = "medium"
	Low           Severity = "low"
	Informational Severity = "informational"
)

type Confidence string

const (
	HighConfidence   Confidence = "high"
	MediumConfidence Confidence = "medium"
	LowConfidence    Confidence = "low"
)

type Finding struct {
	ID           string     `json:"id"`
	RuleID       string     `json:"ruleId"`
	Title        string     `json:"title"`
	Severity     Severity   `json:"severity"`
	Confidence   Confidence `json:"confidence"`
	Target       string     `json:"target"`
	AffectedURLs []string   `json:"affectedUrls,omitempty"`
	Method       string     `json:"method,omitempty"`
	Parameter    string     `json:"parameter,omitempty"`
	Attack       string     `json:"attack,omitempty"`
	Evidence     string     `json:"evidence,omitempty"`
	Description  string     `json:"description"`
	OtherInfo    string     `json:"otherInfo,omitempty"`
	Solution     string     `json:"solution"`
	References   []string   `json:"references"`
	Tags         []string   `json:"tags"`
	DiscoveredAt time.Time  `json:"discoveredAt"`
	ScanID       string     `json:"-"`
}

type ScanReport struct {
	Tool         string    `json:"tool"`
	Target       string    `json:"target"`
	StartedAt    time.Time `json:"startedAt"`
	CompletedAt  time.Time `json:"completedAt"`
	Mode         string    `json:"mode"`
	ToolVersion  string    `json:"toolVersion"`
	DetectedTech []string  `json:"detectedTech,omitempty"`
	Summary      Summary   `json:"summary"`
	Findings     []Finding `json:"findings"`
}

type Summary struct {
	Critical      int `json:"critical"`
	High          int `json:"high"`
	Medium        int `json:"medium"`
	Low           int `json:"low"`
	Informational int `json:"informational"`
}
