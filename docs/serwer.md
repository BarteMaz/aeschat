# Serwer (`aeschat-server`)

Pliki: `server/main.cpp`, `server/server.{hpp,cpp}`, `server/session.{hpp,cpp}`, `server/log.hpp`.

## Zadanie

Serwer to **ślepy przekaźnik**. Przyjmuje połączenia TCP i każdą poprawną strukturalnie ramkę od klienta przesyła bajt w bajt do wszystkich **pozostałych** klientów. Nie zna klucza, więc nie odszyfrowuje ramek i nie sprawdza tagów. Czyta tylko jawne pola: długość i typ.

## Opcje

```
aeschat-server [--port 5555] [--max-clients 32] [--help] [--version]
```

| Opcja | Domyślnie | Opis |
|---|---|---|
| `-p, --port` | 5555 | port TCP (IPv4, wszystkie interfejsy) |
| `-m, --max-clients` | 32 | limit jednoczesnych klientów; nadmiarowe połączenia są od razu zamykane |
| `-h, --help` | | pomoc |
| `-v, --version` | | wersja |

Ctrl+C (SIGINT) i `docker stop` (SIGTERM) zamykają serwer czysto przez `boost::asio::signal_set`: zamknięcie gniazda nasłuchującego, rozłączenie klientów, podsumowanie w logu.

## Klasy

### `Server`

| Metoda | Opis |
|---|---|
| `Server(io_context&, port, max_clients)` | tworzy `tcp::acceptor` |
| `start()` | `co_spawn` korutyny `accept_loop` |
| `stop()` | zamyka acceptor i wszystkie sesje |
| `join(session)` | dodaje sesję do zbioru i ją uruchamia |
| `leave(session)` | usuwa sesję i ją zamyka; wielokrotne wywołanie jest bezpieczne |
| `broadcast(sender, frame, type)` | wysyła ramkę do wszystkich poza nadawcą |
| `port()`, `stats()` | port nasłuchu, liczniki połączeń i ramek |

`accept_loop` to korutyna: `co_await acceptor_.async_accept(use_awaitable)` w pętli, zamiast łańcucha callbacków.

Sesje są przechowywane w `std::set<std::shared_ptr<Session>>`. Wszystko działa na jednym wątku `io_context`, więc zbiór nie wymaga mutexa. Przed iteracją (`stop`, `broadcast`) zbiór jest kopiowany, bo `leave` może go modyfikować w trakcie.

### `Session`

Jedna sesja to jeden klient. `Session` dziedziczy po `std::enable_shared_from_this`: każda z dwóch korutyn trzyma `shared_ptr` do sesji, więc obiekt żyje, dopóki któraś z nich działa.

| Korutyna | Działanie |
|---|---|
| `reader()` | `async_read` 4 bajtów → `protocol::decode_length` (min 29 B, max 64 KiB) → `async_read` reszty → `Frame::parse` (sprawdza typ) → `Server::broadcast`. Błędna ramka rozłącza klienta. |
| `writer()` | wysyła ramki z `std::deque` po kolei, więc na gnieździe trwa najwyżej jedno `async_write` naraz (wymóg Asio). Gdy kolejka jest pusta, czeka na `steady_timer`, który `deliver()` anuluje, żeby go obudzić. |

Ramka jest współdzielona przez wszystkich odbiorców jako `std::shared_ptr<const std::vector<std::byte>>`: jedna alokacja, bez kopiowania.

Ochrona przed wolnym odbiorcą: jeśli kolejka klienta przekroczy `kMaxQueuedFrames` (1024), klient jest rozłączany.

`stop()` zamyka gniazdo (RAII i jawne `close`), co przerywa obie korutyny (`operation_aborted`).

## Logi

Na `stderr`, z czasem lokalnym (`log.hpp`). Treść wiadomości nigdy nie jest logowana, bo serwer jej nie zna:

```
[10:18:01] listening on port 6001 (max 32 clients)
[10:18:02] client #1 connected from 127.0.0.1:51734 (1 online)
[10:18:02] client #1 -> HELLO frame, 47 B, forwarded to 1 client(s)
[10:18:04] client #1 -> BYE frame, 47 B, forwarded to 1 client(s)
[10:18:04] client #1 disconnected (1 online)
[10:18:05] received signal 2, shutting down
[10:18:05] server stopped: 2 connections served, 3 frames forwarded
```
