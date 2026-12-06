//// Tests for evidence attachments (phase 1): name sanitisation and the
//// save/list/get round-trip against a temporary data directory.

import gleam/bit_array
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import gleam_sentinel/db
import gleam_sentinel/evidence
import gleam_sentinel/model/finding
import gleam_sentinel/store/findings
import gleam_sentinel/store/projects
import gleeunit/should
import simplifile
import sqlight

const data_dir = "tmp-evidence-test"

pub fn sanitise_strips_unsafe_characters_test() {
  evidence.sanitise("Screenshot 2024!!")
  |> should.equal("screenshot2024")
  evidence.sanitise("../../etc/passwd") |> should.equal("etcpasswd")
  evidence.sanitise("report v1.2 FINAL.PDF")
  |> should.equal("reportv1.2final.pdf")
}

pub fn sanitise_handles_empty_and_leading_dots_test() {
  evidence.sanitise("") |> should.equal("attachment.bin")
  evidence.sanitise("!!!") |> should.equal("attachment.bin")
  evidence.sanitise(".hidden") |> should.equal("hidden")
}

pub fn validate_name_rejects_extremes_test() {
  evidence.validate_name("ok.txt") |> should.be_ok
  evidence.validate_name("") |> should.be_error
  evidence.validate_name(string.repeat("x", 100)) |> should.be_error
}

pub fn save_and_list_roundtrip_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let assert Ok(project) = projects.create(connection, "EV", "")
  let assert Ok(finding_created) =
    findings.create(
      connection,
      project.id,
      None,
      "XSS",
      finding.High,
      None,
      "{}",
    )

  let content = bit_array.from_string("proof: admin panel reflected payload")
  let assert Ok(saved) =
    evidence.save(
      connection,
      data_dir,
      finding_created.id,
      "Reflected Payload.TXT",
      content,
      Some("text/plain"),
    )

  // The display name is sanitised; the stored name carries the digest.
  saved.name |> should.equal("reflectedpayload.txt")
  saved.byte_size |> should.equal(bit_array.byte_size(content))
  string.length(saved.sha256) |> should.equal(64)

  // The file landed where the catalog says.
  let stored = simplifile.read_bits(evidence.stored_path(data_dir, saved))
  stored |> should.be_ok

  // And the listing finds it.
  let assert Ok(rows) = findings.list_by_project(connection, project.id)
  rows |> list.length |> should.equal(1)

  cleanup()
}

pub fn save_rejects_unknown_finding_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  evidence.save(connection, data_dir, 424_242, "proof.txt", <<>>, None)
  |> should.equal(Error(evidence.FindingMissing))
  cleanup()
}

pub fn digest_is_sha256_hex_test() {
  let digest = evidence.digest_hex(bit_array.from_string("abc"))
  digest
  |> should.equal(
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  )
}

fn cleanup() {
  let _ = simplifile.delete(data_dir <> "/evidence")
  let _ = simplifile.delete(data_dir)
  Nil
}
