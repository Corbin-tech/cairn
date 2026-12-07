import gleeunit/should

@external(erlang, "http_routing_test_ffi", "routes_with_environment_proxy")
fn routes_with_environment_proxy() -> #(String, String)

pub fn ambient_proxy_is_used_but_explicit_direct_bypasses_it_test() {
  routes_with_environment_proxy() |> should.equal(#("proxied", "direct"))
}
