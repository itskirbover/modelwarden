package weights

import (
	"fmt"
	"sort"

	"github.com/itskirbover/modelwarden/internal/model"
)

// ScoreFindings computes an explainable 0-100 risk score with per-rule contribution
// breakdown and diminishing returns for repeated instances of the same rule.
func ScoreFindings(findings []model.Finding) model.RiskSummary {
	if len(findings) == 0 {
		return model.RiskSummary{
			Score:  0,
			Rating: "SAFE",
		}
	}

	// Group by rule ID so duplicate hits of the same rule apply diminishing marginal weight
	// rather than trivially saturating the score on benign noise.
	type ruleBucket struct {
		ruleID   string
		severity model.Severity
		title    string
		count    int
	}
	buckets := make(map[string]*ruleBucket)
	for _, f := range findings {
		b, exists := buckets[f.RuleID]
		if !exists {
			buckets[f.RuleID] = &ruleBucket{
				ruleID:   f.RuleID,
				severity: f.Severity,
				title:    f.Title,
				count:    1,
			}
			continue
		}
		b.count++
		if model.SeverityRank(f.Severity) > model.SeverityRank(b.severity) {
			b.severity = f.Severity
		}
	}

	var contributions []model.ScoreContribution
	total := 0

	for _, b := range buckets {
		base := basePoints(b.severity)
		extra := 0
		if b.count > 1 {
			// Diminishing bonus for multiple occurrences of the same rule
			extra = min((b.count-1)*repeatPoints(b.severity), base/2)
		}
		pts := base + extra
		total += pts

		reason := b.title
		if b.count > 1 {
			reason = fmt.Sprintf("%s (%d occurrences)", b.title, b.count)
		}
		contributions = append(contributions, model.ScoreContribution{
			RuleID:   b.ruleID,
			Severity: b.severity,
			Points:   pts,
			Reason:   reason,
		})
	}

	// Sort contributions highest points first, then by rule ID for determinism.
	sort.Slice(contributions, func(i, j int) bool {
		if contributions[i].Points != contributions[j].Points {
			return contributions[i].Points > contributions[j].Points
		}
		return contributions[i].RuleID < contributions[j].RuleID
	})

	if total > 100 {
		total = 100
	}

	return model.RiskSummary{
		Score:         total,
		Rating:        ratingForScore(total),
		Contributions: contributions,
	}
}

func basePoints(sev model.Severity) int {
	switch sev {
	case model.SeverityCritical:
		return 80
	case model.SeverityHigh:
		return 35
	case model.SeverityMedium:
		return 18
	case model.SeverityLow:
		return 7
	case model.SeverityInfo:
		return 2
	default:
		return 0
	}
}

func repeatPoints(sev model.Severity) int {
	switch sev {
	case model.SeverityCritical:
		return 15
	case model.SeverityHigh:
		return 8
	case model.SeverityMedium:
		return 4
	case model.SeverityLow:
		return 2
	default:
		return 0
	}
}

func ratingForScore(score int) string {
	switch {
	case score >= 80:
		return "CRITICAL"
	case score >= 50:
		return "HIGH"
	case score >= 25:
		return "MEDIUM"
	case score > 0:
		return "LOW"
	default:
		return "SAFE"
	}
}
