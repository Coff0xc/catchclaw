package workbench

// This rollup contains one authorized workspace projection, with one
// tenant, catalog and delegation revision. The same task can support more
// than one case. Never count an effect twice across those cases.
type linkedCases struct {
	Cases     int          `json:"cases"`
	Calls     int          `json:"calls"`
	Effects   int          `json:"effects"`
	Delivered int          `json:"delivered"`
	Items     []linkedCase `json:"items,omitempty"`
}

type linkedCase struct {
	ID      string `json:"id"`
	Subject string `json:"subject"`
	Kind    string `json:"kind"`
}

func (w snapshot) linkedCases(links bool) *linkedCases {
	a := w.analyses["impact"]
	if a.caseImpact == nil {
		return nil
	}
	type call struct{ deployment, agent, task, operation, ref, finding string }
	seen := map[call]bool{}
	var result linkedCases
	for _, v := range a.caseImpact.Report.Cases {
		current := w.caseContext(v.CaseID)
		if current == nil || len(current.Links) == 0 {
			continue
		}
		result.Cases++
		if links {
			result.Items = append(result.Items, linkedCase{v.CaseID, w.byID[v.CaseID].Subject, v.Kind})
		}
		for _, l := range current.Links {
			key := call{l.DeploymentKey, l.AgentKey, l.TaskID, l.OperationID, l.CallID, l.FindingID}
			if seen[key] {
				continue
			}
			seen[key] = true
			result.Calls++
			if l.Effect == "completed" {
				result.Effects++
			}
			if l.Transfer == "delivered" {
				result.Delivered++
			}
		}
	}
	if result.Cases == 0 {
		return nil
	}
	return &result
}
