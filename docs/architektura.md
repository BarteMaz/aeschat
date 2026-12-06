# Architektura

## Moduły

```
online_chat/
├── crypto/      biblioteka statyczna aeschat_crypto      (zero zależności)
├── protocol/    biblioteka statyczna aeschat_protocol    (zależy od crypto)
├── server/      program aeschat-server                   (protocol + Boost)
├── client/      biblioteka aeschat_client_core + program aeschat-client
│                                                         (protocol + Boost + FTXUI)
├── tests/       aeschat_core_tests, aeschat_crypto_tests (GoogleTest)
├── docker/      entrypoint.sh kontenera
└── docs/        ta dokumentacja
```

Graf zależności (strzałka = „używa”):

```
             aeschat-client ──► FTXUI
              │      │
              │      ▼
              │  aeschat_client_core
              │      │
aeschat-server│      │
     │        ▼      ▼
     └──► aeschat_protocol ──► aeschat_crypto   (bez zależności)
     │        ▲
     └──► Boost.Asio, Boost.Program_options ◄── aeschat-client
```

- **crypto** nie zna sieci ani formatu ramek. Dostarcza własną implementację AES-128 (FIPS-197), 2AES (podwójny AES), trybu CTR, CMAC i KDF, wspólny interfejs szyfru `Cipher` z fabryką `make_cipher` oraz narzędzia (klucz RAII, hex, porównanie w stałym czasie). Szczegóły: [crypto.md](crypto.md).
- **protocol** nie zna sieci. Zamienia wiadomości na bajty i odwrotnie (`Frame`, `Message`) i łączy kryptografię w kanał Encrypt-then-MAC (`SecureChannel`). Dzięki temu całość da się testować bez gniazd.
- **server** nie używa `SecureChannel` ani kluczy. Sprawdza tylko strukturę ramki i rozsyła ją dalej.
- **client** spina wszystko: pozwala wybrać algorytm (`--algo` albo menu przy starcie), ładuje klucz, szyfruje i deszyfruje, rysuje UI.

### Wybór algorytmu szyfrującego

```
client/main.cpp                 --algo aes|2aes  albo menu [1] aes / [2] 2aes
   │  crypto::Algorithm + klucze (1 albo 2)
   ▼
protocol::SecureChannel(algorithm, keys)
   │  make_cipher(algorithm, …)            ◄── jedyne miejsce, które zna konkretne klasy
   ▼
crypto::Cipher  (interfejs, metody wirtualne)
   ├── Aes128 final          AES-128, FIPS-197
   └── TwoAes final          E_K2(E_K1(P)) = dwa obiekty Aes128 (kompozycja)
   ▲
   └── używany przez Ctr<Cipher> i Cmac<Cipher>
```

Wzorce: **interfejs + polimorfizm** (`Cipher`), **fabryka** (`make_cipher`), **kompozycja** (`TwoAes` zawiera dwa `Aes128` zamiast kopiować ich kod). Serwer i format ramki nie zmieniły się: serwer dalej tylko przekazuje bajty, a algorytm nie jest przesyłany w ramce. Klienci z różnymi algorytmami odrzucają nawzajem swoje ramki (błąd MAC).

Biblioteka `aeschat_client_core` (`commands.*`, `key_loader.*`) jest wydzielona z klienta, bo nie zależy od terminala i jest testowana jednostkowo.

## Przepływ wiadomości

```
[Klient A: Ui] ─tekst─► Connection::send_chat
                          │  (asio::post na wątek sieciowy)
                          ▼
                 encode_payload(Chat) ──► SecureChannel::seal
                          │                 ├─ nonce = prefiks ‖ licznik
                          │                 ├─ CTR(K_enc)
                          │                 └─ CMAC(K_mac)
                          ▼
                 Frame::serialize ──► async_write ──► TCP
                                                        │
                                   [Serwer: Session::reader]
                                   decode_length → async_read → Frame::parse
                                   Server::broadcast (bez odszyfrowania)
                                                        │
[Klient B] async_read ◄─────────────────────────────────┘
     │
     ▼
Frame::parse ──► SecureChannel::open ──► decode_payload ──► callback
                  ├─ weryfikacja tagu (stały czas)          │
                  └─ dopiero potem CTR                      ▼
                                              Ui::post_message (screen.Post)
```

## Wątki

**Serwer:** jeden wątek z `io_context::run()`. Wszystkie korutyny (pętla `accept`, czytanie i pisanie każdej sesji) działają na nim, więc lista sesji nie potrzebuje mutexa.

**Klient:** dwa wątki.

| Wątek | Co robi | Do czego ma dostęp |
|---|---|---|
| główny | pętla `ftxui::ScreenInteractive::Loop` | historia, pole wpisywania, stan w `Ui` |
| sieciowy (`std::jthread`) | `io_context::run()`: połączenie, korutyny, szyfrowanie | gniazdo, kolejka zapisu, `SecureChannel` w `Connection` |

Komunikacja tylko przez kolejki zadań bibliotek:

- UI → sieć: `boost::asio::post(io_, ...)` w `Connection::send_chat` i `Connection::disconnect`,
- sieć → UI: `ScreenInteractive::Post(...)` + `PostEvent(Event::Custom)` w `Ui::post_*`.

Żadna zmienna nie jest współdzielona między wątkami, więc nie ma mutexów. `SecureChannel` (z licznikiem nonce) żyje wyłącznie na wątku sieciowym.

Kolejność niszczenia w `client/main.cpp`: `Connection` jest zadeklarowany po `Ui`, więc jest niszczony pierwszy. Jego destruktor wysyła BYE i dołącza (`join`) wątek sieciowy, zanim zniknie `Ui`, z którego korzystają callbacki.

## Obsługa błędów

| Sytuacja | Mechanizm | Reakcja |
|---|---|---|
| zła długość / typ ramki | `std::expected<..., ParseError>` | serwer: rozłącza klienta; klient: ostrzeżenie lub rozłączenie |
| błędny tag MAC | `std::expected<..., ChannelError::AuthFailed>` | ramka odrzucona przed odszyfrowaniem, czerwone ostrzeżenie w UI |
| błędna treść po odszyfrowaniu | `std::expected<..., PayloadError>` | ostrzeżenie w UI |
| wyczerpany licznik nonce | `ChannelError::NonceExhausted` | koniec sesji |
| błędy sieci | wyjątki `boost::system::system_error` w korutynach | sesja usuwana / komunikat „Disconnected” |
| zły argument CLI | `boost::program_options::error` | komunikat + `--help`, kod wyjścia 1 |
