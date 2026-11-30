# Klient (`aeschat-client`)

Pliki: `client/main.cpp`, `client/connection.{hpp,cpp}`, `client/ui.{hpp,cpp}`, `client/commands.{hpp,cpp}`, `client/key_loader.{hpp,cpp}`.

## Opcje

```
aeschat-client --nick <nick> (--key <hex> | --key-file <plik>) [--host 127.0.0.1] [--port 5555]
aeschat-client --gen-key [--key-file <plik>]
```

| Opcja                         | Opis                                                         |
| ----------------------------- | ------------------------------------------------------------ |
| `-H, --host`                  | adres serwera (nazwa lub IP), domyślnie `127.0.0.1`          |
| `-p, --port`                  | port, domyślnie 5555                                         |
| `-n, --nick`                  | nick, 1–255 bajtów (wymagany)                                |
| `-k, --key`                   | klucz jako 32 cyfry hex                                      |
| `-f, --key-file`              | plik z kluczem w hex (białe znaki i BOM UTF-8 są ignorowane) |
| `--gen-key`                   | losuje nowy klucz: wypisuje go albo zapisuje do `--key-file` |
| `-h, --help`, `-v, --version` | pomoc, wersja                                                |

Wymagana jest dokładnie jedna z opcji `--key` i `--key-file`.

## Przebieg `main`

1. Parsowanie opcji (Boost.Program_options).
2. Wczytanie klucza (`key_loader`) do `crypto::Key128`.
3. Utworzenie `protocol::SecureChannel` (wyprowadzenie kluczy).
4. Utworzenie `Ui`, potem `Connection` z callbackami przekierowującymi do `Ui::post_*`.
5. `connection.start()` uruchamia wątek sieciowy, `ui.run()` blokuje wątek główny do `/quit`.
6. Zniszczenie `Connection` (BYE + `join` wątku), potem `Ui`.

## `Connection`

Połączenie TCP z serwerem na osobnym wątku (`std::jthread`, który wykonuje `io_context::run()`).

| Metoda publiczna (thread-safe) | Opis                                                                                 |
| ------------------------------ | ------------------------------------------------------------------------------------ |
| `start()`                      | uruchamia korutynę `run` i wątek                                                     |
| `send_chat(text)`              | `asio::post`: szyfruje i kolejkuje wiadomość CHAT                                    |
| `disconnect()`                 | `asio::post`: wysyła BYE i zamyka połączenie po jego wysłaniu (najpóźniej po 500 ms) |
| `~Connection()`                | `disconnect()` + `join` wątku                                                        |

Wewnątrz (tylko wątek sieciowy):

- `run()`: `async_resolve` → `async_connect` → wysłanie HELLO → `read_loop()`,
- `read_loop()`: odczyt ramek tak jak w serwerze, potem `handle_frame`,
- `handle_frame()`: `Frame::parse` → `SecureChannel::open` (błędny MAC daje ostrzeżenie) → `decode_payload` → `on_message`,
- `writer()`: kolejka zapisu z jednym aktywnym `async_write`,
- `enqueue()`: `encode_payload` → `SecureChannel::seal` → `serialize` → kolejka.

`SecureChannel` jest używany wyłącznie na wątku sieciowym, więc licznik nonce nie jest współdzielony między wątkami.

### Callbacki (`ConnectionCallbacks`)

| Callback                            | Kiedy                                                 |
| ----------------------------------- | ----------------------------------------------------- |
| `on_message(Message)`               | poprawnie odszyfrowana i zdekodowana wiadomość        |
| `on_warning(string)`                | odrzucona ramka (MAC, format), błąd szyfrowania       |
| `on_state(ConnectionState, string)` | `Connecting`, `Connected`, `Disconnected` (z powodem) |

Są wywoływane **na wątku sieciowym**, a `Ui` przekazuje je na swój wątek.

## `Ui` (FTXUI)

```
╭ AESChat ────────────────────────────────────────╮
│[12:00:01] alice: hi                             │  historia (przewijana)
│[12:00:05] * bob joined the chat                 │
│[12:00:06] ! rejected a frame: MAC ...           │  ostrzeżenie (czerwone)
├─────────────────────────────────────────────────┤
│> type a message or /help                        │  pole Input
╰───────────────┬───────────┬─────────────────────╯
 127.0.0.1:5555 │ Connected │ 🔒 AES-128-CTR + CMAC   alice   pasek statusu
```

- Komponenty: `ScreenInteractive::Fullscreen`, `Input` (Enter wysyła), `Renderer`, `CatchEvent` (PageUp/PageDown, Ctrl+C), elementy `window`, `vbox`, `hbox`, `separator`, `paragraph`, `yframe`, `vscroll_indicator`.
- Rodzaje wpisów historii: `Incoming` (nick na cyjanowo), `Own` (nick na zielono), `System` (`*`, szary), `Warning` (`!`, czerwony, pogrubiony).
- Własne wiadomości są dodawane lokalnie, bo serwer nie odsyła ich nadawcy.
- Przewijanie: `scroll_offset_` to liczba wpisów od dołu. Wpis na tej pozycji dostaje dekorator `focus`, więc `yframe` przewija się do niego. 0 oznacza śledzenie nowych wiadomości.
- Ctrl+C działa jak `/quit` (wysyła BYE). Dlatego `ForceHandleCtrlC(false)`.
- Metody `post_message`, `post_warning`, `post_state` są thread-safe: używają `screen_.Post(...)` i `PostEvent(Event::Custom)`, który wymusza odświeżenie.

## Komendy (`commands.hpp`)

`parse_command(string_view) -> Command`, gdzie `Command = std::variant<EmptyInput, SendText, HelpCommand, QuitCommand, ClearCommand, InfoCommand, UnknownCommand>`. `Ui::handle_submit` obsługuje wynik przez `std::visit`.

| Wejście      | Wynik                          |
| ------------ | ------------------------------ |
| `/help`      | lista komend                   |
| `/info`      | parametry szyfrowania          |
| `/clear`     | czyści historię                |
| `/quit`      | BYE i wyjście                  |
| `//tekst`    | wysyła `/tekst`                |
| `/cokolwiek` | `UnknownCommand` (ostrzeżenie) |
| pusta linia  | nic                            |
| inny tekst   | wysłanie wiadomości            |

Komendy rozróżniają wielkość liter, a białe znaki wokół są ignorowane.

## Klucz (`key_loader.hpp`)

| Funkcja                    | Opis                                                      |
| -------------------------- | --------------------------------------------------------- |
| `parse_key_hex(text)`      | 32 cyfry hex → `Key128`; ignoruje białe znaki i BOM UTF-8 |
| `load_key_file(path)`      | czyta plik i parsuje (bufor tekstu jest potem zerowany)   |
| `save_key_file(path, key)` | zapisuje klucz w hex z nową linią                         |
