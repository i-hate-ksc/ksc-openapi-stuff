import csv
import socket
import subprocess
import sys
import traceback
import warnings
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime
from pathlib import Path

# импорты пронумерованы для упоминания в комментариях дальше
from KlAkOAPI.AdmServer import KlAkAdmServer            # 1
from KlAkOAPI.ChunkAccessor import KlAkChunkAccessor    # 2 
from KlAkOAPI.HostGroup import KlAkHostGroup            # 3
from KlAkOAPI.SrvView import KlAkSrvView                # 4
from KlAkOAPI.Params import KlAkArray                   # 5


# ----------------------------
# Данные сервера для подключению
# ----------------------------

# Настройки удалённого подключения
# !!! KSC_SERVER задавать ТОЛЬКО в соответствии с тем именем / IP на которое выпущен сертификат !!!
KSC_SERVER = "ksc-server.example.local"
KSC_PORT = 13299    # Это стандартный порт

# Локальная копия сертификата на компьютере, где запускается ноутбук.
# Пример: r"C:\\KSC\\klserver.cer"
# Пустая строка временно отключает проверку TLS-сертификата.
KSC_CERTIFICATE = r""

# Имя виртуального сервера. Для подключения к основному серверу оставьте пустым.
KSC_VSERVER = ""

# Название стороннего ПО для поиска. Регистр не важен, требуется точное совпадение.
TARGET_PRODUCT = "microsoft teams"

# Основа пути для файлов с результатом. Расширения .txt и .csv добавятся автоматически.
# Path.cwd() – папка откуда запущен скрипт, ksc_software_inventory НАЗВАНИЕ ФАЙЛА
PATH_FOR_RESULT = Path.cwd() / "ksc_software_inventory"
# Можно вот так: PATH_FOR_RESULT = Path(r"C:\KSC_exports\ksc_software_inventory")

# Папка для логов.
PATH_FOR_LOGS = Path.cwd()
# Можно вот так: PATH_FOR_LOGS = Path(r"C:\KSC_logs")

# Форматы выгрузки результата. Можно оставить только один: ("txt",) или ("csv",).
RESULT_FORMATS = ("txt", "csv")




# ----------------------------
# Подключение с удалённого компьютера к KSC через OpenAPI
# ----------------------------

def GetRemoteServer(server_address, server_port, certificate_path="", vserver=""):
    #>>>-----------------Проверяет, что адрес вообще указан---------------------->
    server_address = server_address.strip()
    if (server_address == "") or (server_address == "ksc-server.example.local"):
        raise ValueError("Укажите настоящее имя или IP-адрес сервера в KSC_SERVER.")

    server_url = f"https://{server_address}:{server_port}"

    #>>>-----------------Отделение сетевой проблемы от ошибки TLS или авторизации---------------------->
    resolved_ip = socket.gethostbyname(server_address)
    print(f"[1/3] DNS: {server_address} -> {resolved_ip}")

    with socket.create_connection((server_address, server_port), timeout=5):
        print(f"[2/3] TCP: порт {server_port} доступен")

    #>>>-----------------Проверка пути к сертификату---------------------->
    if certificate_path:
        certificate = Path(certificate_path).expanduser().resolve()
        if not certificate.is_file():
            raise FileNotFoundError(
                f"Не найдена локальная копия сертификата KSC: {certificate}"
            )
        verify = str(certificate)
        print(f"TLS: проверяем сервер по сертификату {certificate}")
    else:
        verify = False
        warnings.warn(
            "Проверка TLS-сертификата отключена. Используйте это только для диагностики.",
            RuntimeWarning,
        )

    #>>>-----------------Проверка учётки запускающего---------------------->
    # whoami нужен только для диагностики: его строка не передаётся в KSC.
    # KlAkOAPI получает реальную учётную запись из security token процесса Windows.
    windows_identity = subprocess.check_output(
        ["whoami"], text=True, encoding="utf-8", errors="replace"
    ).strip()
    print(f"Windows-учётка процесса: {windows_identity}")

    #>>>-----------------Создание объекта server---------------------->
    # None, None включают интегрированную Windows-аутентификацию (NTLM/Kerberos).
    server = KlAkAdmServer.Create(
        server_url, None, None, verify=verify, vserver=vserver
    )

    # эту настройку нужно закрепить явно
    server.session.verify = verify

    print("[3/3] HTTPS/OpenAPI: сеанс создан")

    return server         



# ----------------------------
# Функции для выполнения задач скрипта
# ----------------------------

def FindProductOnHosts(server, target_product):
    #>>>-----------------Ищет точное название ПО и хосты для каждой его версии---------------------->
    products, inventory_total = GetInventoryProducts(server)
    target = target_product.casefold()

    matching_products = []
    for product in products:
        if product["name"].casefold() == target:
            matching_products.append(product)   # каждый product — это словарь dict → matching_products – список словарей

    print(
        f'Записей с точным названием "{target_product}": '
        f"{len(matching_products)}"
    )

    rows = []
    seen_rows = set()
    for index, product in enumerate(matching_products, start=1):
        print(
            f'[{index}/{len(matching_products)}] Ищем хосты: '
            f'{product["name"]} {product["version"]}'
        )
        hosts = GetHostsByInventoryProductId(server, product["id"])
        print(f"  Найдено хостов: {len(hosts)}")

        for host in hosts:
            row_key = (host["id"], product["id"])
            if row_key in seen_rows:    # если уже записали что на этом хосте есть эта версия, то не записываем вновь
                continue    # Не выполнять оставшуюся часть текущего прохода цикла и сразу перейти к следующему хосту.
            seen_rows.add(row_key)
            rows.append(
                {
                    "host": host["name"],
                    "product": product["name"],
                    "version": product["version"],
                }
            )

    rows.sort(
        key=lambda row: (
            row["host"].casefold(),
            row["product"].casefold(),
            row["version"].casefold(),
        )
    )
    return rows, inventory_total, len(matching_products)


def GetInventoryProducts(server):
    #>>>-----------------Получает общий реестр ПО, известный серверу KSC---------------------->
    # по идее, можно оптимизировать, и стремиться сразу искать совпадения с введённым названием ПО
    # но полный реестр интересен для реализации дальнейшей части идеи этой проги

    # InvSrvViewName содержит по отдельной записи на каждую комбинацию ПО/версии.
    srv_view = KlAkSrvView(server)
    iterator_id = None

    try:
        iterator_id = srv_view.ResetIterator(
            wstrViewName="InvSrvViewName",
            wstrFilter="",
            # SrvView в нашей версии KlAkOAPI требует типизированные массивы.
            # Обычный list с вложенным dict приводит к KSC error 1192: "Field 'type' is not found".
            vecFieldsToReturn=KlAkArray([
                "strID",
                "wstrDisplayName",
                "wstrDisplayVersion",
            ]),
            vecFieldsToOrder=KlAkArray([
                {"Name": "wstrDisplayName", "Asc": True}
            ]),
            pParams={},
            lifetimeSec=300,
        ).OutPar("wstrIteratorId")

        total = srv_view.GetRecordCount(iterator_id).RetVal()
        print(f"Записей ПО в реестре KSC: {total}")

        products = []
        step = 500
        for start in range(0, total, step):
            # У GetRecordRange конечная позиция включается в диапазон.
            end = min(start + step - 1, total - 1)
            records = srv_view.GetRecordRange(
                iterator_id, start, end
            ).OutPar("pRecords")
            items = GetParamValue(records, "KLCSP_ITERATOR_ARRAY", [])

            for item in items:
                product_id = GetParamValue(item, "strID", "")
                name = GetParamValue(item, "wstrDisplayName", "")
                version = GetParamValue(item, "wstrDisplayVersion", "") or "н/д"
                if product_id and name:
                    products.append(
                        {
                            "id": str(product_id),
                            "name": str(name),
                            "version": str(version),
                        }
                    )

        return products, total
    finally:
        if iterator_id is not None:
            srv_view.ReleaseIterator(iterator_id)


def GetHostsByInventoryProductId(server, product_id):
    #>>>-----------------Получает хосты с конкретной записью ПО по её strID---------------------->
    host_group = KlAkHostGroup(server) # ~ KlAkOAPI.HostGroup.KlAkHostGroup(server), но из-за импорта 3 можно записать короче
    chunk_accessor = KlAkChunkAccessor(server) # ~ KlAkOAPI.ChunkAccessor.KlAkChunkAccessor(server) аналогично
    accessor = None

    try:
        safe_product_id = EscapeKscFilterValue(product_id)
        accessor = host_group.FindHosts(
            # KLHST_INVENTORY_PRODUCT_STRID — поисковое поле: глобальный ID
            # конкретной записи ПО (название + версия) в инвентаризации KSC.
            wstrFilter=(
                f'(KLHST_INVENTORY_PRODUCT_STRID = "{safe_product_id}")'
            ),
            # KLHST_WKS_HOSTNAME — внутренний уникальный ID хоста в KSC; KLHST_WKS_DN — отображаемое имя хоста.
            vecFieldsToReturn=["KLHST_WKS_HOSTNAME", "KLHST_WKS_DN"],
            # Список правил сортировки
            vecFieldsToOrder=[],
            # KLGRP_FIND_FROM_CUR_VS_ONLY=True говорит искать только в текущем виртуальном сервере KSC
            pParams={"KLGRP_FIND_FROM_CUR_VS_ONLY": True},
            # время существования серверной выборки в секундах, если не делать release
            lMaxLifeTime=300,
        ).OutPar("strAccessor")
        # .OutPar("strAccessor") = Возьми из результата вызова выходной параметр с именем strAccessor.
        # т к FindHosts() возвращает ID выборки через именованный выходной параметр

        total = chunk_accessor.GetItemsCount(accessor).RetVal()
        hosts = []
        step = 1000
        for start in range(0, total, step):
            chunk = chunk_accessor.GetItemsChunk(
                accessor, start, step
            ).OutPar("pChunk")

            # ↓ Возьми из контейнера chunk поле KLCSP_ITERATOR_ARRAY. Если такого поля нет — верни пустой список [].
            items = GetParamValue(chunk, "KLCSP_ITERATOR_ARRAY", [])
            for item in items:
                host_id = GetParamValue(item, "KLHST_WKS_HOSTNAME", "")
                host_name = GetParamValue(item, "KLHST_WKS_DN", "") or host_id
                if host_id:
                    hosts.append({"id": host_id, "name": host_name})

        return hosts
    
    finally:
        # Release удаляет только временную серверную выборку, данные KSC не меняются.
        if accessor is not None:
            chunk_accessor.Release(accessor)


def GetParamValue(container, key, default=None):
    #>>>-----------------Читает поле и из dict, и из KlAkParams---------------------->
    # KlAkOAPI возвращает KlAkParams: он поддерживает обращение [key],
    # но, в отличие от обычного словаря Python, не имеет метода .get().
    if container is None:
        return default

    # KlAkParams бросает собственное исключение, если поля нет. Оно не является
    # KeyError, поэтому сначала проверяем опубликованный контейнером список имён.
    get_names = getattr(container, "GetNames", None)
    if callable(get_names):
        try:
            if key not in get_names():
                return default
        except Exception:
            # Если конкретная версия обёртки не сумеет отдать имена, ниже всё
            # равно попробуем обычное чтение поля.
            pass

    try:
        return container[key]
    except (KeyError, TypeError, IndexError):
        return default


def GetParamNames(container):
    #>>>-----------------Возвращает имена полей dict или KlAkParams---------------------->
    if container is None:
        return []
    if isinstance(container, dict):
        return list(container.keys())

    get_names = getattr(container, "GetNames", None)
    if callable(get_names):
        return list(get_names())

    return []


def EscapeKscFilterValue(value):
    #>>>-----------------Экранирует строку для поискового фильтра KSC---------------------->
    # В синтаксисе фильтров KSC кавычка внутри строкового значения удваивается.
    return str(value).replace('"', '""')



# ----------------------------
# Вспомогательные функции (экспорт в файл и тд.)
# ----------------------------

def SaveResults(rows, target_product, output_path, formats):
    #>>>-----------------Сохраняет один результат в выбранных форматах---------------------->
    output_path = Path(output_path).expanduser().resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)

    unknown_formats = set(formats) - {"txt", "csv"}
    if unknown_formats:
        raise ValueError(
            f"Неизвестные форматы результата: {', '.join(sorted(unknown_formats))}"
        )

    saved_paths = []

    if "txt" in formats:
        txt_path = output_path.with_suffix(".txt")
        text = FormatSoftwareAsText(rows, target_product)
        txt_path.write_text(text + "\n", encoding="utf-8-sig")
        saved_paths.append(txt_path)

    if "csv" in formats:
        csv_path = output_path.with_suffix(".csv")
        with csv_path.open("w", newline="", encoding="utf-8-sig") as csv_file:
            writer = csv.writer(csv_file, delimiter=";")
            writer.writerow(["Host Name", "Product Name", "Version"])
            for row in rows:
                writer.writerow(
                    [row["host"], row["product"], row["version"]]
                )

        saved_paths.append(csv_path)

    return saved_paths


def FormatSoftwareAsText(rows, target_product):
    #>>>-----------------Формирует читаемый текстовый результат---------------------->
    lines = [f'Искомое ПО: "{target_product}"', f"Найдено строк: {len(rows)}", ""]
    lines.append("Host Name | Product Name | Version")
    lines.append("-" * 80)
    for row in rows:
        lines.append(
            f'{row["host"]} | {row["product"]} | {row["version"]}'
        )

    return "\n".join(lines)


# ----------------------------
# MAIN и вывод логов
# ----------------------------

def RunWithLogging():
    #>>>-----------------создаёт лог и пишет туда весь вывод---------------------->
    script_name = Path(__file__).stem #__file__ — встроенная переменная Python, содержащая путь к запущенному файлу.
    start_time = datetime.now()
    log_name = f"{script_name}_{start_time:%d%m%Y_%H%M}_logs.txt"

    log_directory = Path(PATH_FOR_LOGS).expanduser()

    # Создаём указанную папку вместе с недостающими родительскими папками.
    log_directory.mkdir(parents=True, exist_ok=True)
    log_path = log_directory.resolve() / log_name

    exit_code = 0
    #with гарантирует, что файл закроется после выхода из вложенного блока, даже если произойдёт ошибка.
    with log_path.open("w", encoding="utf-8-sig") as log_file:
        # Перенаправляем в файл обычный вывод, предупреждения и сообщения об ошибках.
        with redirect_stdout(log_file), redirect_stderr(log_file):
            # Всё, что выполняется внутри этого блока, отправляется вывод в log_file:
            print(f"Запуск: {start_time:%d.%m.%Y %H:%M:%S}")
            print(f"Скрипт: {Path(__file__).resolve()}")
            print(f"Лог: {log_path.resolve()}\n")

            try:
                Main()
            except Exception:
                exit_code = 1
                print("\nВыполнение завершилось с ошибкой:")
                traceback.print_exc()
            else:
                print("\nВыполнение завершено успешно.")

    return exit_code


def Main():
    # Создание объекта server. Его используют другие функции
    server = GetRemoteServer(
        server_address=KSC_SERVER,
        server_port=KSC_PORT,
        certificate_path=KSC_CERTIFICATE,
        vserver=KSC_VSERVER,
    )

    target_product = TARGET_PRODUCT.strip()
    if not target_product:
        raise ValueError("TARGET_PRODUCT не может быть пустым.")

    # Получение общего реестра ПО и поиск точного названия на хостах
    print(f'\nИщем стороннее ПО: "{target_product}"')
    rows, inventory_records, matching_product_records = FindProductOnHosts(
        server, target_product
    )

    # Не выдаём пустой реестр KSC за честный результат «ПО не найдено».
    if inventory_records == 0:
        raise RuntimeError(
            "Реестр программ KSC (InvSrvViewName) пуст. Проверьте, видны ли "
            "программы в интерфейсе KSC и доступны ли они учётной записи OpenAPI."
        )

    # Вывод результата в лог
    print("\nProof-of-work: сервер вернул общий реестр программ")
    print(f"Получено записей ПО из InvSrvViewName: {inventory_records}")
    print(f"Подходящих записей ПО с учётом версий: {matching_product_records}")
    print(f"Совпадений найдено: {len(rows)}")

    # Сохранение одного результата во всех форматах из RESULT_FORMATS
    saved_paths = SaveResults(
        rows,
        target_product,
        PATH_FOR_RESULT,
        RESULT_FORMATS,
    )

    print("\nЛокальная выгрузка сохранена:")
    for saved_path in saved_paths:
        print(f"- {saved_path}")
    print(f"Найдено строк с указанным ПО: {len(rows)}")


if __name__ == "__main__":
    sys.exit(RunWithLogging())
