# Dokumentacja kodu AESChat

Dokumentacja opisuje **obecny stan kodu**: sieć, protokół, serwer, klient, testy i Docker są zaimplementowane, a algorytmy kryptograficzne są stubami (interfejsy + opisy, bez implementacji).

| Dokument | Zawartość |
|---|---|
| [architektura.md](architektura.md) | moduły, graf zależności, przepływ danych, model wątków, obsługa błędów |
| [crypto.md](crypto.md) | moduł `crypto/`: API, kontrakty, **lista stubów do zaimplementowania** |
| [protocol.md](protocol.md) | specyfikacja protokołu v1: ramka, wiadomości, klucze, zasady bezpieczeństwa; moduł `protocol/` |
| [serwer.md](serwer.md) | `aeschat-server`: klasy `Server` i `Session`, korutyny, broadcast, logi |
| [klient.md](klient.md) | `aeschat-client`: `Connection`, `Ui`, komendy, ładowanie klucza |
| [testy.md](testy.md) | testy GoogleTest, etykiety `core`/`crypto`, źródła wektorów |
| [docker.md](docker.md) | Dockerfile, usługi docker compose, tryb deweloperski, Windows + WSL |

Konwencje w kodzie:

- standard **C++23**, przestrzeń nazw `aeschat::<moduł>`,
- klasy `PascalCase`, funkcje i zmienne `snake_case`, pola prywatne z sufiksem `_`, stałe `kName`,
- dane binarne zawsze jako `std::byte` w `std::span` / `std::array` / `std::vector` (bez gołych wskaźników),
- błędy oczekiwane (parsowanie, MAC) zwracane przez `std::expected`, wyjątki tylko dla sytuacji wyjątkowych (sieć, `NotImplemented`),
- funkcje zwracające wynik lub błąd mają `[[nodiscard]]`,
- komentarze i identyfikatory po angielsku, dokumentacja po polsku,
- formatowanie: `.clang-format` (styl Google, wcięcie 4, 100 kolumn).
