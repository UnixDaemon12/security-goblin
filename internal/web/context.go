package web

// Related context on an incident page: what paired suite tools say about
// the incident's host or address (Map Goblin: where it sits in the
// network; Uptime Goblin: whether it was up). Security Goblin consumes no
// suite views yet, so the panel is static and says each tool is not
// paired. When consumer pairing lands, the rows fill from it here, and the
// page keeps calling it context, never proof: it is another tool's view,
// fetched later, not evidence this tool recorded.

type contextRow struct {
	Tool   string
	Status string
	Paired bool
}

type contextPanel struct {
	Rows []contextRow
}

// relatedContext is the panel for an incident. It takes nothing yet: no
// suite context is fetched, so nothing about the incident leaves this
// tool to build it.
func relatedContext() contextPanel {
	return contextPanel{Rows: []contextRow{
		{Tool: "Map Goblin", Status: "not paired"},
		{Tool: "Uptime Goblin", Status: "not paired"},
	}}
}
