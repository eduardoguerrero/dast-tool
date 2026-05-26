package scan

type EventKind string

const (
	EventStarted         EventKind = "started"
	EventSpiderProgress  EventKind = "spider_progress"
	EventPassiveProgress EventKind = "passive_progress"
	EventActiveProgress  EventKind = "active_progress"
	EventReportReady     EventKind = "report_ready"
	EventDone            EventKind = "done"
	EventError           EventKind = "error"
)

type ProgressEvent struct {
	Kind    EventKind
	Phase   string
	Percent int
	Message string
	Err     error
}
