import csv
import socket
import subprocess
import sys
import traceback
import warnings
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime
from pathlib import Path

from KlAkOAPI.AdmServer import KlAkAdmServer
from KlAkOAPI.HostGroup import KlAkHostGroup


# ----------------------------
# Данные сервера для подключению
# ----------------------------

# Настройки удалённого подключения
# !!! KSC_SERVER задавать ТОЛЬКО в соответствии с тем именем / IP на которое выпущен сертификат !!!
KSC_SERVER = "ksc-server.example.local"
KSC_PORT = 13299  # Это стандартный порт

# Локальная копия сертификата на компьютере, где запускается ноутбук.
# Пример: r"C:\\KSC\\klserver.cer"
# Пустая строка временно отключает проверку TLS-сертификата.
KSC_CERTIFICATE = r""

# Имя виртуального сервера. Для подключения к основному серверу оставьте пустым.
KSC_VSERVER = ""

# Основа пути для файлов с результатом. Расширения .txt и .csv добавятся автоматически.
# Path.cwd() – папка откуда запущен скрипт
PATH_FOR_RESULT = Path.cwd() / "ksc_group_hierarchy"
# Можно вот так: PATH_FOR_RESULT = Path(r"C:\KSC_exports\ksc_group_hierarchy")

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

def FlattenGroups(groups, level=1):
    #>>>-----------------Дерево GetSubgroups() → плоский список для вывода---------------------->
    rows = []
    for group in groups or []:
        rows.append(
            {"level": level, "id": group["id"], "name": group["name"]}
        )
        if "groups" in group:
            rows.extend(FlattenGroups(group["groups"], level + 1))

    return rows


def GetGroupHierarchy(server):
    #>>>-----------------Читает дерево групп с сервера KSC---------------------->
    host_group = KlAkHostGroup(server)
    root_group_id = host_group.GroupIdGroups().RetVal()
    subgroups = host_group.GetSubgroups(root_group_id, 0).RetVal()
    rows = FlattenGroups(subgroups)

    return root_group_id, rows


def FormatHierarchyAsText(rows, root_group_id):
    #>>>-----------------Формирует читаемое текстовое дерево---------------------->
    lines = [f"Managed devices (root id: {root_group_id})"]
    for row in rows:
        indent = "  " * row["level"]
        lines.append(f'{indent}+- {row["name"]} (id: {row["id"]})')

    return "\n".join(lines)



# ----------------------------
# Вспомогательные функции (экспорт в файл и тд.)
# ----------------------------

def SaveResults(rows, root_group_id, output_path, formats):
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
        text = FormatHierarchyAsText(rows, root_group_id)
        txt_path.write_text(text + "\n", encoding="utf-8-sig")
        saved_paths.append(txt_path)

    if "csv" in formats:
        csv_path = output_path.with_suffix(".csv")
        max_level = max((row["level"] for row in rows), default=1)

        with csv_path.open("w", newline="", encoding="utf-8-sig") as csv_file:
            writer = csv.writer(csv_file, delimiter=";")
            writer.writerow(
                [f"Уровень {level}" for level in range(1, max_level + 1)]
            )

            # Каждая группа занимает отдельную строку, а её уровень определяет столбец.
            for row in rows:
                csv_row = [""] * max_level
                csv_row[row["level"] - 1] = f'{row["name"]} (id: {row["id"]})'
                writer.writerow(csv_row)

        saved_paths.append(csv_path)

    return saved_paths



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

    # Получение данных от KSC
    root_group_id, rows = GetGroupHierarchy(server)

    # Вывод полученного дерева в лог
    print("\nProof-of-work: сервер вернул иерархию групп администрирования")
    # print(FormatHierarchyAsText(rows, root_group_id))

    # Сохранение одного результата во всех форматах из RESULT_FORMATS
    saved_paths = SaveResults(
        rows,
        root_group_id,
        PATH_FOR_RESULT,
        RESULT_FORMATS,
    )

    print("\nЛокальная выгрузка сохранена:")
    for saved_path in saved_paths:
        print(f"- {saved_path}")
    print(f"Получено дочерних групп: {len(rows)}")


if __name__ == "__main__":
    sys.exit(RunWithLogging())
