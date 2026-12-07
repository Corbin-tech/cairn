-module(sentinel_http_ffi).
-export([request/5, provider_request/3, monotonic_milliseconds/0]).

monotonic_milliseconds() -> erlang:monotonic_time(millisecond).

%% Small hackney wrapper that exposes proxy routing. gleam_hackney does not
%% currently pass hackney options through, so egress profiles are applied
%% here. ProxyUrl is empty for direct egress.
request(Method, Url, Headers, Body, ProxyUrl) ->
    Base = [with_body, {follow_redirect, false}, {recv_timeout, 15000}],
    case proxy_options(ProxyUrl) of
        {ok, ProxyOptions} ->
            case hackney:request(Method, Url, Headers, Body, ProxyOptions ++ Base) of
                {ok, Status, RespHeaders, RespBody} -> {ok, {Status, RespHeaders, RespBody}};
                {ok, Status, RespHeaders} -> {ok, {Status, RespHeaders, <<>>}};
                {error, Reason} -> {error, unicode:characters_to_binary(io_lib:format("~p", [Reason]))}
            end;
        error -> {error, <<"invalid proxy address">>}
    end.

provider_request(Url, Headers, Body) ->
    Options = [with_body, {proxy, false}, {follow_redirect, false},
               {connect_timeout, 5000}, {recv_timeout, 15000}, {max_body_size, 131072}],
    case hackney:request(<<"POST">>, Url, Headers, Body, Options) of
        {ok, Status, RespHeaders, RespBody} -> {ok, {Status, RespHeaders, RespBody}};
        {ok, Status, RespHeaders} -> {ok, {Status, RespHeaders, <<>>}};
        {error, _} -> {error, <<"provider request failed">>}
    end.

proxy_options(<<>>) -> {ok, [{proxy, false}]};
proxy_options(Url) ->
    case hackney:parse_proxy_url(Url) of
        {ok, #{scheme := Scheme, host := [_ | _], port := Port}}
            when (Scheme =:= http orelse Scheme =:= socks5),
                 is_integer(Port), Port > 0, Port =< 65535 ->
            {ok, [{proxy, Url}]};
        _ -> error
    end.
