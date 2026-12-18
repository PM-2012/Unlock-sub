        auto_config(f"Автоподбор - Обычный ({len(ordinary_group)})", ordinary_group),
    ]

    selected, selected_keys = [], set()
    for node in white_group + ordinary_group:
        key = server_key(node)
        if key not in selected_keys:
            selected_keys.add(key)
            selected.append(node)
    remaining = [node for node in reachable if server_key(node) not in selected_keys]
    for node in choose(remaining, LIST_SIZE):
        if len(selected) >= LIST_SIZE:
            break
        key = server_key(node)
        if key not in selected_keys:
            selected_keys.add(key)
            selected.append(node)

    counters = {}
    for node in selected:
        output.append(single_config(server_title(node, counters), node))

    validate_output(output)
    save_output(output)
    print(
        f"[DONE] профилей={len(output)}; отдельных={len(selected)}; "
        f"время={time.time() - started:.1f}s; файл={OUTPUT_FILE}",
        file=sys.stderr,
    )

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Сборка отменена", file=sys.stderr)
        sys.exit(1)
    except Exception as error:
        print(f"ОШИБКА СБОРКИ: {error}", file=sys.stderr)
        sys.exit(1)
