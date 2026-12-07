-module(http_routing_test_ffi).
-export([routes_with_environment_proxy/0]).

routes_with_environment_proxy() ->
    {ok, _} = application:ensure_all_started(hackney),
    {ok, Listener} = gen_tcp:listen(0, [binary, {active, false}, {ip, {127,0,0,1}}]),
    {ok, Port} = inet:port(Listener),
    Base = <<"http://127.0.0.1:", (integer_to_binary(Port))/binary>>,
    Url = <<Base/binary, "/fixture">>,
    Env = [{Key, os:getenv(Key)} || Key <- ["http_proxy", "no_proxy", "NO_PROXY"]],
    spawn(fun() -> respond(Listener), respond(Listener) end),
    try
        true = os:putenv("http_proxy", binary_to_list(Base)),
        true = os:unsetenv("no_proxy"),
        true = os:unsetenv("NO_PROXY"),
        {ok, {200, _, Ambient}} = sentinel_http_ffi:request(<<"GET">>, Url, [], <<>>),
        {ok, {200, _, Direct}} = sentinel_http_ffi:request(<<"GET">>, Url, [], <<>>, <<>>),
        {Ambient, Direct}
    after
        gen_tcp:close(Listener),
        lists:foreach(fun
            ({Key, false}) -> os:unsetenv(Key);
            ({Key, Value}) -> os:putenv(Key, Value)
        end, Env)
    end.

respond(Listener) ->
    {ok, Socket} = gen_tcp:accept(Listener, 3000),
    try
        ok = inet:setopts(Socket, [{packet, line}]),
        {ok, RequestLine} = gen_tcp:recv(Socket, 0, 3000),
        read_headers(Socket),
        Body = case RequestLine of
            <<"GET http://", _/binary>> -> <<"proxied">>;
            <<"GET /fixture ", _/binary>> -> <<"direct">>
        end,
        ok = gen_tcp:send(Socket, [<<"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: ">>,
                                   integer_to_binary(byte_size(Body)), <<"\r\n\r\n">>, Body])
    after
        gen_tcp:close(Socket)
    end.

read_headers(Socket) ->
    case gen_tcp:recv(Socket, 0, 3000) of
        {ok, <<"\r\n">>} -> ok;
        {ok, _} -> read_headers(Socket)
    end.
