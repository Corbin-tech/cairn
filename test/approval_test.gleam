//// Tests for the approval state machine and task lifecycle model.

import gleam_sentinel/model/approval
import gleam_sentinel/model/task
import gleeunit/should

pub fn pending_can_be_approved_test() {
  approval.decide(approval.Pending, approval.Approve)
  |> should.equal(Ok(approval.Approved))
}

pub fn pending_can_be_denied_test() {
  approval.decide(approval.Pending, approval.Deny)
  |> should.equal(Ok(approval.Denied))
}

pub fn approved_is_immutable_test() {
  approval.decide(approval.Approved, approval.Deny)
  |> should.equal(Error(Nil))
}

pub fn denied_is_immutable_test() {
  approval.decide(approval.Denied, approval.Approve)
  |> should.equal(Error(Nil))
}

pub fn only_auto_bypasses_review_test() {
  approval.bypasses_review(approval.Auto) |> should.equal(True)
  approval.bypasses_review(approval.Manual) |> should.equal(False)
  approval.bypasses_review(approval.AiReviewed) |> should.equal(False)
}

pub fn mode_roundtrip_test() {
  approval.mode_from_string(approval.mode_to_string(approval.Manual))
  |> should.equal(Ok(approval.Manual))
  approval.mode_from_string("bogus") |> should.equal(Error(Nil))
}

pub fn task_lifecycle_forward_test() {
  let assert Ok(task.Running) = task.advance(task.Queued)
  let assert Ok(task.Completed) = task.advance(task.Running)
  Nil
}

pub fn task_lifecycle_is_one_way_test() {
  task.advance(task.Completed) |> should.equal(Error(Nil))
  task.advance(task.Failed) |> should.equal(Error(Nil))
}

pub fn task_fail_only_from_running_test() {
  let assert Ok(task.Failed) = task.fail(task.Running)
  task.fail(task.Queued) |> should.equal(Error(Nil))
}
