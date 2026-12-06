# Docker

Obraz `aeschat:latest` zawiera kompletne środowisko (Ubuntu 24.04, GCC 14, CMake, Ninja, Boost, ccache, gdb) i zbudowany projekt w `/build`. Ten sam obraz służy do testów, uruchamiania serwera i klienta oraz do pracy deweloperskiej.

## Pliki

| Plik | Rola |
|---|---|
| `Dockerfile` | instaluje zależności, kopiuje źródła do `/src`, buduje projekt do `/build` |
| `docker/entrypoint.sh` | punkt wejścia `aeschat <komenda>` |
| `docker-compose.yml` | usługi `server`, `client`, `aeschat`, `dev` |
| `.dockerignore` | wyklucza `build/`, `.git/`, `keys/` z kontekstu |

## Komendy kontenera (`aeschat <komenda>`)

| Komenda | Działanie |
|---|---|
| `server [opcje]` | `aeschat-server` |
| `client [opcje]` | `aeschat-client` |
| `gen-key [plik] [aes\|2aes]` | losuje klucz (dla `2aes` dwa klucze): wypisuje go albo zapisuje do pliku; `-` zamiast pliku wypisuje |
| `test [argumenty ctest]` | przyrostowy build + `ctest --output-on-failure` |
| `build` | przyrostowy build z `/src` do `/build` |
| `shell` | bash |
| `help` | lista komend |
| inna | wykonywana bez zmian, np. `ctest --test-dir /build -L core` |

## Usługi compose

| Usługa | Do czego | Przykład |
|---|---|---|
| `server` | serwer w tle, port 5555 wystawiony na hosta | `docker compose up -d server` |
| `client` | interaktywny klient połączony z `server` (TTY) | `docker compose run --rm client --nick alice --key-file /keys/chat.key` |
| `aeschat` | dowolna komenda w obrazie | `docker compose run --rm aeschat test` |
| `dev` | źródła z dysku zamontowane w `/src`, build w wolumenie `dev-build` | `docker compose run --rm dev test -L crypto` |

`client`, `aeschat` i `dev` mają profil `tools`, więc `docker compose up` ich nie uruchamia (`docker compose run` działa normalnie). Katalog `./keys` jest montowany w `/keys` we wszystkich usługach poza `server`, który klucza nie potrzebuje.

## Typowy scenariusz

```bash
docker compose build
docker compose run --rm aeschat test -L core
docker compose run --rm aeschat gen-key /keys/chat.key
docker compose up -d server
docker compose logs -f server                                            # terminal 1
docker compose run --rm client --nick alice --key-file /keys/chat.key    # terminal 2
docker compose run --rm client --nick bob   --key-file /keys/chat.key    # terminal 3
docker compose run --rm client --nick eve   --key ffffffffffffffffffffffffffffffff  # zły klucz
docker compose down
```

## Praca nad kodem

Są dwie możliwości:

1. **Tryb dev, do testów (zalecany):** `docker compose run --rm dev test -L crypto`. Źródła są brane prosto z dysku, kompilowane jest tylko to, co się zmieniło, a wynik zostaje w wolumenie `dev-build` między uruchomieniami.
2. **Przebudowa obrazu, do czatu:** `docker compose build` kopiuje aktualne źródła do obrazu. ccache (cache BuildKit) sprawia, że kompilowane są tylko zmienione pliki. Potem usługi `server` i `client` używają nowych binarek.

Reset wolumenu dev (np. po zmianie wersji zależności): `docker compose down -v`.

## Windows + WSL

- Docker Desktop z backendem WSL 2, komendy w PowerShellu albo w terminalu WSL.
- Klient TUI najlepiej wygląda w Windows Terminal (kolory, emoji 🔒). Kontener ustawia `TERM=xterm-256color` i `LANG=C.UTF-8`.
- `.gitattributes` wymusza końce linii LF dla `*.sh` i `Dockerfile`, a Dockerfile dodatkowo usuwa `\r` z `entrypoint.sh`, więc klon z `core.autocrlf=true` też działa.
- Klucz generuj komendą `gen-key /keys/chat.key`, a nie przekierowaniem `>` w PowerShellu (PowerShell 5 zapisuje pliki w UTF-16).
- Strefa czasowa w kontenerze: zmienna `TZ` (domyślnie `Europe/Warsaw`), można ją nadpisać: `$env:TZ="UTC"; docker compose up -d server`.

## Bez docker compose

```bash
docker build -t aeschat .
docker run --rm aeschat test
docker network create aeschat-net
docker run -d --name aeschat-server --network aeschat-net -p 5555:5555 aeschat server
docker run --rm -it --network aeschat-net -v "$PWD/keys:/keys" aeschat \
    client --host aeschat-server --nick alice --key-file /keys/chat.key
```
