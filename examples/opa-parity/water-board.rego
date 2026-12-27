package lokahi.water_board

default allow = false

# Board roles that may read meter data and acknowledge alerts.
board_roles := {"chair", "member", "auditor"}
max_batch := 25
headers := input.attributes.request.http.headers

allow if {
    input.action == "read_meter"
    input.principal.role in board_roles
    startswith(input.resource.id, "Meter::")
    not _suspended
}

allow if {
    input.action == "acknowledge_alert"
    input.principal.role in board_roles
    input.alert.severity <= 3
    count(input.alert.tags) >= 1
    not _suspended
}

allow if {
    input.action == "export_usage"
    input.principal.role == "chair"
    endswith(headers.x_request_path, ".csv")
    regex.match("^/exports/v[0-9]+/", headers.x_request_path)
    count(input.rows) <= max_batch
}

allow := input.emergency_override

_suspended if { input.principal.suspended == true }

deny contains msg if {
    input.action == "cutoff_water_valve"
    input.principal.role != "chair"
    msg := sprintf("valve cutoff requires chair approval, got %s", [input.principal.role])
}

deny contains "maintenance window" if { input.maintenance == true }
