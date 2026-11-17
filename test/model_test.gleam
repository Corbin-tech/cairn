//// Tests for models: severity ordering and asset tag round-trips.

import gleam_sentinel/model/asset
import gleam_sentinel/model/finding
import gleeunit/should

pub fn severity_order_ranks_test() {
  {
    finding.severity_order(finding.Critical) > finding.severity_order(finding.High)
  }
  |> should.be_true
  {
    finding.severity_order(finding.Info) < finding.severity_order(finding.Low)
  }
  |> should.be_true
}

pub fn severity_roundtrip_test() {
  finding.severity_from_string(finding.severity_to_string(finding.High))
  |> should.equal(Ok(finding.High))
}

pub fn finding_status_roundtrip_test() {
  finding.status_from_string("false_positive")
  |> should.equal(Ok(finding.FalsePositive))
}

pub fn tags_roundtrip_test() {
  asset.decode_tags(asset.encode_tags(["web", "auth", " exposed "]))
  |> should.equal(["web", "auth", "exposed"])
}

pub fn empty_tags_roundtrip_test() {
  asset.decode_tags(asset.encode_tags([])) |> should.equal([])
}
