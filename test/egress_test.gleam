import gleam/option.{Some}
import gleam_sentinel/db
import gleam_sentinel/model/egress
import gleam_sentinel/store/egress as profiles
import gleam_sentinel/store/projects
import gleeunit/should
import sqlight

pub fn bracketed_ipv6_proxy_hosts_are_accepted_and_preserved_test() {
  use connection <- sqlight.with_connection(":memory:")
  let assert Ok(Nil) = db.migrate(connection)
  let assert Ok(project) = projects.create(connection, "IPv6 egress", "")
  let assert Ok(http) =
    profiles.create(
      connection,
      project.id,
      "HTTP",
      egress.HttpProxy,
      "[::1]",
      Some(8080),
      "",
      "",
    )
  let assert Ok(socks) =
    profiles.create(
      connection,
      project.id,
      "SOCKS",
      egress.Socks5,
      "[::1]",
      Some(1080),
      "",
      "",
    )
  egress.proxy_url(http) |> should.equal(Some("http://[::1]:8080"))
  egress.proxy_url(socks) |> should.equal(Some("socks5://[::1]:1080"))
  egress.valid_address("::1", Some(8080)) |> should.be_false
  egress.valid_address("[::1]/other", Some(8080)) |> should.be_false
}
