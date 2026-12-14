# Verify Checksum

Rozszerzenie Chrome (Manifest V3), które po każdym pobraniu liczy sumę kontrolną pliku i porównuje ją z oczekiwaną.

## Co robi

Po zakończeniu pobierania rozszerzenie liczy SHA-256 pliku i szuka oczekiwanej sumy w tej kolejności (stronę odczytuje już w chwili startu pobierania, bo wiele stron zmienia się zaraz potem):

1. **Suma wpisana ręcznie** w okienku rozszerzenia („Oczekiwana suma dla następnego pobrania”). Dotyczy pierwszego pobrania rozpoczętego po jej ustawieniu.
2. **Plik z sumą obok pobranego pliku**: `plik.sha256`, `plik.sha256sum`, `plik.sha512`, a w tym samym katalogu `SHA256SUMS`, `sha256sums.txt`, `checksums.txt`. Obsługiwany jest format GNU (`<hash>  plik`) i BSD (`SHA256 (plik) = <hash>`).
3. **SourceForge**: sumy SHA-256/SHA-1 z listy plików projektu (strona pobierania ich nie pokazuje).
4. **Strona, z której pobrano plik**: rozszerzenie automatycznie zbiera wszystkie sumy ze strony (także ukryte, np. w zwiniętych sekcjach). Jeśli któraś jest równa sumie pliku, wynik to „zgodna”. Jeśli przy nazwie pliku stoi inna suma, wynik to „niezgodna”. Same niepasujące sumy w innych miejscach strony (np. dla innych plików) nie wywołują alarmu.

Na stronie, z której pobrano plik, wyskakuje komunikat o zgodności z obiema sumami: oczekiwaną (ze strony lub z pliku sum) i policzoną z pobranego pliku. Wynik pojawia się też jako powiadomienie, znaczek na ikonie (✓ zgodna, ✗ niezgodna, # tylko policzona) oraz na liście ostatnich pobrań. Przy każdym pobraniu można też wkleić sumę później i kliknąć „Porównaj”.

Algorytm jest rozpoznawany po długości sumy: SHA-1 (40), SHA-256 (64), SHA-384 (96), SHA-512 (128). SHA-256 liczony jest strumieniowo dla plików dowolnej wielkości; SHA-1/384/512 dla plików do 1 GiB. MD5 nie jest obsługiwane.

Strona **„Sprawdź plik z dysku”** liczy sumę dowolnego pliku wybranego z dysku lub upuszczonego na stronę. Plik nie opuszcza komputera.

## Podpisy PGP

Suma kontrolna z tej samej strony co plik chroni głównie przed uszkodzeniem pliku. Jeśli ktoś przejmie serwer, podmieni i plik, i sumę. Podpis PGP potwierdza, że plik wydał właściciel klucza.

Rozszerzenie szuka podpisu:

- samego pliku: `plik.asc`, `plik.sig`, `plik.gpg`, `plik.sign` (ASCII i binarne, także tryb tekstowy),
- listy sum, z której wzięło oczekiwaną sumę: `SHA256SUMS.gpg` / `.asc` / `.sig` / `.sign` albo listy podpisanej w treści (`gpg --clearsign`).

Klucz publiczny bierze z zatwierdzonych kluczy, a gdy go tam nie ma, z keys.openpgp.org. **Zaufanie działa per strona (TOFU):**

- **✓ poprawny, klucz zaufany:** klucz został wcześniej zatwierdzony dla tej strony.
- **⚠ poprawny, klucz niezatwierdzony:** podpis się zgadza, ale klucz jest nowy. Porównaj odcisk z tym, który autor podaje w niezależnym miejscu, i kliknij „Ufam temu kluczowi”.
- **✗ innym kluczem niż zwykle:** dla tej strony zatwierdzono już inny klucz. To może oznaczać podmianę pliku.
- **✗ niepoprawny:** plik albo lista sum nie zgadza się z podpisem.

Na GitHubie i SourceForge klucz jest zapamiętywany dla konkretnego projektu, a nie dla całego serwisu. Klucze można też dodać ręcznie na stronie **„Klucze PGP”** (dla jednej strony albo `*` dla wszystkich). Weryfikację robi [OpenPGP.js](https://github.com/openpgpjs/openpgpjs) 6.3.3 (LGPL-3.0+), dołączony bez zmian w `src/vendor/`.

## Ograniczenie, o którym warto wiedzieć

Rozszerzenia Chrome nie mogą czytać plików z dysku po ścieżce. Dlatego po pobraniu plik jest **pobierany ponownie z tego samego adresu** (z pamięci podręcznej, jeśli się da) i to ten strumień jest haszowany. Rozszerzenie porównuje rozmiar z plikiem na dysku i ostrzega, gdy się różni. Dla linków jednorazowych, `blob:` i `data:` automatyczne sprawdzenie nie zadziała; wtedy użyj strony „Sprawdź plik z dysku”.

## Instalacja (tryb deweloperski)

1. Otwórz `chrome://extensions` i włącz **Tryb dewelopera**.
2. Kliknij **Załaduj rozpakowane** i wskaż katalog `src/`.

## Rozwój

```sh
npm test       # testy jednostkowe (Node 20+, bez zależności)
npm run zip    # paczka do Chrome Web Store
```

Struktura:

- `src/background.js`: service worker, obsługa pobrań, szukanie oczekiwanej sumy, powiadomienia
- `src/lib/sha256.js`: strumieniowy SHA-256
- `src/lib/hasher.js`: haszowanie strumienia (SHA-256 + opcjonalnie SHA-1/384/512 przez WebCrypto)
- `src/lib/checksums.js`: parsowanie plików z sumami, wyszukiwanie sum w tekście strony
- `src/lib/pgp.js`: weryfikacja podpisów (odłączonych i clearsign), decyzja o zaufaniu
- `src/pgpcheck.js`: szukanie podpisów, pobieranie kluczy, magazyn zaufanych kluczy
- `src/keys.*`: zarządzanie zaufanymi kluczami
- `src/popup.*`: okienko rozszerzenia; `src/verify.*`: sprawdzanie pliku z dysku
