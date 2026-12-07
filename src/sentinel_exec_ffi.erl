-module(sentinel_exec_ffi).
-export([exec_in/4, which/1, ensure_dir/1, command_env/1]).

%% Environment policy for approved commands. Only these variables pass
%% through; everything else, including SENTINEL_TOKEN and any provider or
%% GitHub key the operator exported, is unset for the child. Proxy variables
%% are kept so an operator's ambient routing still applies: dropping them
%% would silently send traffic direct.
-define(CORE_ENV, ["HOME", "LANG", "LC_ALL", "LC_CTYPE", "LOGNAME", "PATH",
                   "SHELL", "TERM", "TMPDIR", "USER", "TZ"]).
-define(PROXY_ENV, ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"]).
-define(SECRET_MARKERS, ["KEY", "SECRET", "TOKEN", "PASSWORD", "PASSWD",
                         "CREDENTIAL"]).

exec_in(Command, Dir, TimeoutMs, MaxBytes) ->
    case filelib:is_dir(unicode:characters_to_list(Dir)) of
        false -> {error, invalid_workspace};
        true ->
            case filelib:is_file("/bin/sh") of
                false -> {error, shell_missing};
                true ->
                    Port = open_port(
                        {spawn_executable, "/bin/sh"},
                        [
                            {args, ["-c", unicode:characters_to_list(Command)]},
                            {cd, unicode:characters_to_list(Dir)},
                            {env, command_env(os:getenv())},
                            binary,
                            exit_status,
                            stderr_to_stdout,
                            hide
                        ]
                    ),
                    OsPid = case erlang:port_info(Port, os_pid) of
                        {os_pid, Pid} -> Pid;
                        _ -> undefined
                    end,
                    Deadline = erlang:monotonic_time(millisecond) + TimeoutMs,
                    collect(Port, OsPid, [], 0, MaxBytes, Deadline)
            end
    end.

%% The `{env, ...}` list for open_port: every inherited variable that the
%% policy does not allow is unset (`{Name, false}`).
command_env(Inherited) ->
    lists:filtermap(
        fun(Entry) ->
            case string:split(Entry, "=") of
                [Name | _] when Name =/= "" ->
                    case allowed(Name) of
                        true -> false;
                        false -> {true, {Name, false}}
                    end;
                _ -> false
            end
        end,
        Inherited
    ).

allowed(Name) ->
    Upper = string:uppercase(Name),
    Listed = lists:member(Upper, ?CORE_ENV) orelse lists:member(Upper, ?PROXY_ENV),
    Secret = lists:any(fun(Marker) -> string:find(Upper, Marker) =/= nomatch end,
                       ?SECRET_MARKERS),
    Listed andalso not Secret.

collect(Port, OsPid, Acc, Size, MaxBytes, Deadline) ->
    Remaining = Deadline - erlang:monotonic_time(millisecond),
    case Remaining =< 0 of
        true -> timed_out(Port, OsPid, Acc, Size, MaxBytes);
        false ->
            receive
                {Port, {data, Data}} ->
                    %% Keep draining past the cap so the child never blocks on
                    %% a full pipe, but stop holding the bytes.
                    case Size >= MaxBytes of
                        true -> collect(Port, OsPid, Acc, Size + byte_size(Data), MaxBytes, Deadline);
                        false -> collect(Port, OsPid, [Data | Acc], Size + byte_size(Data), MaxBytes, Deadline)
                    end;
                {Port, {exit_status, Status}} ->
                    {ok, {Status, finish(Acc, Size, MaxBytes)}}
            after Remaining ->
                timed_out(Port, OsPid, Acc, Size, MaxBytes)
            end
    end.

%% A timeout ends the whole process tree, not just our end of the pipe:
%% closing the port alone leaves `sh -c` and its children running.
timed_out(Port, OsPid, Acc, Size, MaxBytes) ->
    kill_tree(OsPid),
    catch port_close(Port),
    {error, {timed_out, valid_utf8(finish(Acc, Size, MaxBytes))}}.

kill_tree(undefined) -> ok;
kill_tree(OsPid) ->
    Pids = [OsPid | descendants(OsPid, process_table())],
    signal("TERM", Pids),
    timer:sleep(300),
    signal("KILL", Pids),
    ok.

signal(Sig, Pids) ->
    Args = string:join([integer_to_list(P) || P <- Pids], " "),
    _ = os:cmd("kill -" ++ Sig ++ " " ++ Args ++ " 2>/dev/null"),
    ok.

%% {Pid, ParentPid} pairs from ps; empty when ps is unavailable, in which
%% case only the shell itself is signalled.
process_table() ->
    Lines = string:split(os:cmd("ps -A -o pid= -o ppid= 2>/dev/null"), "\n", all),
    lists:filtermap(
        fun(Line) ->
            case string:lexemes(Line, " \t") of
                [P, PP] ->
                    case {string:to_integer(P), string:to_integer(PP)} of
                        {{Pid, []}, {Parent, []}} -> {true, {Pid, Parent}};
                        _ -> false
                    end;
                _ -> false
            end
        end,
        Lines
    ).

descendants(Pid, Table) ->
    Children = [C || {C, Parent} <- Table, Parent =:= Pid],
    Children ++ lists:append([descendants(C, Table) || C <- Children]).

finish(Acc, Size, MaxBytes) ->
    Bin = iolist_to_binary(lists:reverse(Acc)),
    case Size > MaxBytes of
        false -> Bin;
        true ->
            Kept = binary:part(Bin, 0, min(byte_size(Bin), MaxBytes)),
            Note = io_lib:format("~n[output truncated: ~B of ~B bytes kept]~n", [byte_size(Kept), Size]),
            <<(valid_utf8(Kept))/binary, (unicode:characters_to_binary(Note))/binary>>
    end.

%% The longest valid UTF-8 prefix, so a cut through a multi-byte character
%% does not turn the whole output into an error.
valid_utf8(Bin) ->
    case unicode:characters_to_binary(Bin, utf8, utf8) of
        Valid when is_binary(Valid) -> Valid;
        {error, Good, _} -> Good;
        {incomplete, Good, _} -> Good
    end.

which(Name) ->
    case os:find_executable(unicode:characters_to_list(Name)) of
        false -> error;
        Path -> {ok, unicode:characters_to_binary(Path)}
    end.

ensure_dir(Dir) ->
    case filelib:ensure_dir(filename:join(unicode:characters_to_list(Dir), "keep")) of
        ok -> {ok, nil};
        {error, _} -> error
    end.
