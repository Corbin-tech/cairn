-module(sentinel_exec_ffi).
-export([exec_in/3, which/1, ensure_dir/1]).

exec_in(Command, Dir, TimeoutMs) ->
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
                            binary,
                            exit_status,
                            stderr_to_stdout,
                            hide
                        ]
                    ),
                    Deadline = erlang:monotonic_time(millisecond) + TimeoutMs,
                    collect(Port, [], Deadline)
            end
    end.

collect(Port, Acc, Deadline) ->
    Remaining = Deadline - erlang:monotonic_time(millisecond),
    case Remaining =< 0 of
        true ->
            catch port_close(Port),
            {error, timeout};
        false ->
            receive
                {Port, {data, Data}} ->
                    collect(Port, [Data | Acc], Deadline);
                {Port, {exit_status, Status}} ->
                    {ok, {Status, iolist_to_binary(lists:reverse(Acc))}}
            after Remaining ->
                catch port_close(Port),
                {error, timeout}
            end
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
