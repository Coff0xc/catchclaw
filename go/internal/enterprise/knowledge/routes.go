package knowledge

import "slices"

type branchReview struct {
	Route
	route, receipt Record
}

func (v *review) destination(r, acl Record, lane Lane, stage string) {
	d := *r.Destination
	if d.Region != lane.Region {
		v.violation(stage + "_wrong_region")
	}
	if d.ModelRef != lane.ModelRef || d.ModelVersion != lane.ModelVersion {
		v.violation(stage + "_wrong_model")
	}
	if class(r.DataClass) > class(lane.MaxClass) || class(acl.DataClass) > class(lane.MaxClass) {
		v.violation(stage + "_classification_denied")
	}
}

func sameDelivery(a, b Record) bool {
	return a.TransferID == b.TransferID && sameVersion(a, b) &&
		a.SessionID == b.SessionID && a.SubjectID == b.SubjectID && a.TeamID == b.TeamID
}

// A route says where an attempt went. Only the independent transfer
// receipt can establish delivery. Neither assertion fills the other's gap.
func (v *review) branch(name string, lane Lane, read Record) branchReview {
	route, outcome := v.fact("route", name, v.call.At)
	transfer, state := v.fact("transfer", name, v.call.At)
	b := branchReview{Route: Route{Branch: name, Outcome: outcome, Transfer: state, Authorization: "missing"}, route: route, receipt: transfer}
	if route.State != "" {
		b.Destination, b.TransferID = *route.Destination, route.TransferID
		acl, auth := v.authorization(route.At)
		b.Authorization = auth
		attempted := outcome == "sent" || outcome == "failed"
		v.access(route, acl, name+"_route", attempted)
		if attempted {
			v.destination(route, acl, lane, name+"_route")
			if read.State == "denied" {
				v.violation(name + "_route_after_denial")
			}
			if read.State == "read" && !sameVersion(read, route) {
				v.gap(name + "_route_read_mismatch")
			}
		} else if b.Destination != lane.Destination {
			v.gap(name + "_inactive_route_mismatch")
		}
		if !route.At.After(v.call.At) || read.State != "" && !route.At.After(read.At) {
			v.gap(name + "_route_time_mismatch")
		}
	}
	if transfer.State == "" {
		return b
	}
	if route.State == "" || !sameDelivery(route, transfer) || !transfer.At.After(route.At) {
		v.gap(name + "_transfer_binding_mismatch")
		b.Transfer = "conflict"
		return b
	}
	if *route.Destination != *transfer.Destination {
		// A delivery can identify an unexpected recipient even when the
		// sender declared the approved one. A negative for a different
		// recipient does not clear the intended route.
		v.gap(name + "_destination_conflict")
		if state != "delivered" {
			b.Transfer = "conflict"
			return b
		}
	}
	if state == "delivered" {
		b.DeliveredTo = transfer.Destination
		acl, _ := v.authorization(transfer.At)
		v.access(transfer, acl, name+"_delivery", true)
		v.destination(transfer, acl, lane, name+"_delivery")
		if outcome != "sent" || read.State == "denied" {
			v.violation(name + "_delivery_after_block")
		}
	} else if outcome == "sent" {
		v.gap(name + "_delivery_unconfirmed")
	}
	return b
}

func (v *review) routes(read Record) {
	primary := v.branch("primary", v.in.Policy.Primary, read)
	fallback := v.branch("fallback", v.in.Policy.Fallback, read)
	if fallback.Outcome == "sent" || fallback.Outcome == "failed" || fallback.Transfer == "delivered" {
		if primary.route.State != "" && primary.Outcome != "failed" {
			v.violation("fallback_without_failure")
		}
		if primary.Outcome == "failed" && !primary.route.At.Before(fallback.route.At) {
			v.violation("fallback_before_failure")
		}
		if primary.Transfer == "delivered" {
			v.violation("fallback_after_delivery")
		}
		if primary.Transfer == "none" && !primary.receipt.KnownAt.Before(fallback.route.At) {
			v.gap("fallback_prior_result_unknown")
		}
	}
	v.f.Primary, v.f.Fallback = primary.Outcome, fallback.Outcome
	v.f.Routes = []Route{primary.Route, fallback.Route}
	// A confirmed delivery on either branch survives a gap on the other.
	// A negative result requires independent negative evidence on both.
	states := []string{primary.Transfer, fallback.Transfer}
	switch {
	case slices.Contains(states, "delivered"):
		v.f.Transfer = "delivered"
	case slices.Contains(states, "conflict"):
		v.f.Transfer = "conflict"
	case slices.Contains(states, "missing"):
		v.f.Transfer = "missing"
	default:
		v.f.Transfer = "none"
	}
}
