# Dokumentacja kodu AESChat

Dokumentacja opisuje **obecny stan kodu**: projekt jest kompletny. Sieć, protokół, serwer, klient, testy, Docker i własna implementacja kryptografii (AES-128 oraz 2AES do wyboru przy starcie, w trybie CTR + CMAC, KDF) są gotowe, a wszystkie 102 testy przechodzą.

| Dokument | Zawartość |
|---|---|
| [architektura.md](architektura.md) | moduły, graf zależności, przepływ danych, model wątków, obsługa błędów |
| [crypto.md](crypto.md) | moduł `crypto/`: **implementacja AES-128, CTR, CMAC i KDF**, użycie w czacie, API, kontrakty |
| [protocol.md](protocol.md) | specyfikacja protokołu v1: ramka, wiadomości, klucze, zasady bezpieczeństwa; moduł `protocol/` |
| [serwer.md](serwer.md) | `aeschat-server`: klasy `Server` i `Session`, korutyny, broadcast, logi |
| [klient.md](klient.md) | `aeschat-client`: `Connection`, `Ui`, komendy, ładowanie klucza |
| [testy.md](testy.md) | testy GoogleTest, etykiety `core`/`crypto`, źródła wektorów |
| [docker.md](docker.md) | Dockerfile, usługi docker compose, tryb deweloperski, Windows + WSL |

Konwencje w kodzie:

- standard **C++23**, przestrzeń nazw `aeschat::<moduł>`,
- klasy `PascalCase`, funkcje i zmienne `snake_case`, pola prywatne z sufiksem `_`, stałe `kName`,
- dane binarne zawsze jako `std::byte` w `std::span` / `std::array` / `std::vector` (bez gołych wskaźników),
- błędy oczekiwane (parsowanie, MAC) zwracane przez `std::expected`, wyjątki tylko dla sytuacji wyjątkowych (sieć, złe argumenty),
- funkcje zwracające wynik lub błąd mają `[[nodiscard]]`,
- komentarze i identyfikatory po angielsku, dokumentacja po polsku,
- formatowanie: `.clang-format` (styl Google, wcięcie 4, 100 kolumn).
