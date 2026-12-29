package envelope

import (
	"errors"
	"fmt"
)

// Lanes and job types.
const (
	LaneExecutor = "executor"
	LaneControl  = "control"

	TypeAction    = "action"
	TypeAppDeploy = "appdeploy"
	TypeCancel    = "cancel"
)

// CheckLane applies the lane rules: the control lane carries only cancel, the
// executor lane never does, and only cancel names a target.
func CheckLane(j Job) error {
	switch {
	case j.Lane == LaneExecutor && (j.Type == TypeAction || j.Type == TypeAppDeploy):
		if j.Target != nil {
			return errors.New("an executor job cannot name a target")
		}
	case j.Lane == LaneControl && j.Type == TypeCancel:
		if j.Target == nil || j.Target.JobID == "" || j.Target.Attempt < 1 {
			return errors.New("cancel needs a target job id and attempt")
		}
	default:
		return fmt.Errorf("lane %q with type %q is not supported", j.Lane, j.Type)
	}
	return nil
}
