# CryptoCourse

Курсовой проект по основам криптографии — файловое хранилище с шифрованием на клиенте. Перед загрузкой клиент шифрует файл с помощью RC6 или Camellia и добавляет к имени `.koty`. Например, `report.pdf` становится `report.pdf.koty`. При скачивании клиент расшифровывает файл. Ключ остаётся на компьютере пользователя.

## Запуск на Windows

Понадобятся .NET SDK 10.0.400 (см. [global.json](global.json)) и рабочая нагрузка `maui-windows`. Если она ещё не установлена, выполните `dotnet workload install maui-windows`.

Откройте два терминала в корне проекта. В первом запустите сервер и оставьте его работать.

```powershell
dotnet run --project src/CryptoCourse.Server -- --urls http://localhost:5000
```

Во втором запустите клиент.

```powershell
dotnet run --project src/CryptoCourse.Client
```

Введите логин и пароль, нажмите **«Зарегистрироваться»**, затем **«Войти»**. Для локального запуска по HTTP используйте учебный пароль. Базу SQLite сервер создаст автоматически.

Выберите файл, введите ключ и нажмите **«Зашифровать и загрузить»**. Для скачивания выберите файл в списке, укажите тот же ключ, алгоритм, режим и дополнение, затем нажмите **«Скачать и расшифровать»**. Неверный ключ не всегда вызывает ошибку, поэтому сохраните исходник до проверки результата.

## Стек

- **Язык и платформа** — C#, .NET 10.
- **Клиент** — .NET MAUI для Windows, XAML, HttpClient.
- **Сервер** — ASP.NET Core Minimal API, JWT, Entity Framework Core и SQLite.
- **Тесты** — xUnit.

## Части проекта

| Каталог | Назначение |
| --- | --- |
| [CryptoCourse.Client](src/CryptoCourse.Client/) | Интерфейс, регистрация и вход, шифрование и расшифрование файлов, обмен с сервером и обработка формата `.koty`. |
| [CryptoCourse.Server](src/CryptoCourse.Server/) | Выдаёт JWT и проверяет доступ к файлам. Хранит учётные записи в `data/storage.db`, а файлы каждого пользователя в `data/files/<id>/`. |
| [CryptoCourse.Cryptography](src/CryptoCourse.Cryptography/) | Собственные реализации RC6 и Camellia. `SymmetricContext` обрабатывает последовательность блоков с выбранным режимом и дополнением. |
| [CryptoCourse.Contracts](src/CryptoCourse.Contracts/) | Общие типы данных для клиента и сервера — логин и пароль, ответ с токеном, путь и размер файла. |
| [tests](tests/) | Автоматические тесты алгоритмов, клиентских сервисов и серверного API. |
| [manualentrypoints](manualentrypoints/) | Консольные "тыкалки" для проверки одного блока, текста или файла без запуска сервера. |

## Сборка и тесты

```powershell
dotnet build CryptoCourse.slnx
dotnet test CryptoCourse.slnx --no-build
```
