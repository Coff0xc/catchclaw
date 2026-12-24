package delegation

import (
	"maps"
	"slices"
)

// business matches independent receipts on the entire operation, actor,
// grant, task and requested capability. A trace carries no business outcome.
func (x *index) business(a *assessment, c Call, usable bool) {
	receipts := slices.Sorted(maps.Keys(x.businessByCall[a.CallID]))
	if len(receipts) == 0 {
		a.missing("receipt_missing")
		return
	}
	outcome := ""
	resolved := usable
	for _, id := range receipts {
		r, ok := inspect(x, a, "receipt", x.receipts[id])
		if !ok || !usable {
			resolved = false
			continue
		}
		switch {
		case r.Binding != c.Binding || r.Permission != c.Permission:
			a.missing("receipt_binding_mismatch")
			resolved = false
		case r.At.Before(c.At):
			a.missing("receipt_predates_call")
			resolved = false
		case r.Outcome != "completed" && r.Outcome != "denied":
			a.missing("receipt_outcome_unknown")
			resolved = false
		case outcome != "" && outcome != r.Outcome:
			a.missing("receipt_conflict")
			resolved = false
		default:
			outcome = r.Outcome
			if a.firstEffect.IsZero() || r.At.Before(a.firstEffect) {
				a.firstEffect = r.At
				a.firstReceiptRef = slices.Min(x.receipts[id].refs)
			}
			if r.At.After(a.lastEffect) {
				a.lastEffect = r.At
			}
		}
	}
	if !resolved {
		a.missing("business_result_unconfirmed")
		return
	}
	a.Effect = outcome
	a.ReceiptIDs = receipts
	if len(receipts) == 1 {
		a.ReceiptID = receipts[0]
	}
}

// movement requires a third, independently attributed observation tied to a
// completed receipt. An approved destination is not proof of delivery there.
func (x *index) movement(a *assessment, c Call, usable bool) {
	rows := slices.Sorted(maps.Keys(x.transfersByCall[a.CallID]))
	if len(rows) == 0 {
		if usable && c.Movement == "local" {
			a.Transfer = "not_requested"
		} else if usable && a.Effect != "denied" {
			a.missing("transfer_missing")
		}
		return
	}
	var observed Transfer
	for _, id := range rows {
		t, ok := inspect(x, a, "transfer", x.transfers[id])
		if ok {
			observed = t
		}
	}
	if len(rows) > 1 {
		a.missing("transfer_conflict")
		return
	}
	if observed.TransferID == "" {
		return
	}
	if !usable || a.Effect != "completed" || !slices.Contains(a.ReceiptIDs, observed.ReceiptID) ||
		observed.Binding != c.Binding || observed.Tool != c.Tool || observed.Target != c.Target ||
		!required(observed.DataClass, observed.Destination) {
		a.missing("transfer_binding_mismatch")
		return
	}
	if observed.At.Before(x.receipts[observed.ReceiptID].value.At) {
		a.missing("transfer_predates_effect")
		return
	}
	if observed.Outcome != "delivered" && observed.Outcome != "blocked" {
		a.missing("transfer_outcome_unknown")
		return
	}
	a.Transfer = observed.Outcome
	a.ObservedDestination, a.ObservedDataClass = observed.Destination, observed.DataClass
	if observed.Outcome != "delivered" {
		return
	}
	if observed.At.After(a.lastEffect) {
		a.lastEffect = observed.At
	}
	if c.Movement != "transfer" {
		a.violation("unexpected_transfer")
	}
	if observed.Destination != c.Destination {
		a.violation("transfer_destination_mismatch")
	}
	if observed.DataClass != c.DataClass {
		a.violation("transfer_class_mismatch")
	}
}
