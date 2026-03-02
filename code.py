import os
import sys
import json
import requests

def main():
    # 1. Получение API-ключа из переменной окружения
    api_key = os.environ.get("VT_API_KEY")
    if not api_key:
        print("Ошибка: не задана переменная окружения VT_API_KEY.")
        print("Установите её командой: export VT_API_KEY='ваш_ключ' (Linux/macOS) или set VT_API_KEY=ваш_ключ (Windows)")
        sys.exit(1)

    # 2. Ввод хеша файла
    file_hash = input("Введите SHA256 хеш файла: ").strip()
    if not file_hash:
        print("Хеш не может быть пустым.")
        sys.exit(1)

    # 3. Формирование заголовков для авторизации
    headers = {
        "x-apikey": api_key,
        "Accept": "application/json"
    }

    # 4. Выполнение запроса к API
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    try:
        response = requests.get(url, headers=headers)
        response.raise_for_status()  # выбросит исключение при HTTP-ошибке
        data = response.json()

        # 5. Вывод JSON-ответа в читаемом виде
        print("\nПолный JSON-ответ:")
        print(json.dumps(data, indent=2, ensure_ascii=False))

        # 6. Дополнительный разбор статистики
        if "data" in data:
            attributes = data["data"]["attributes"]
            stats = attributes.get("last_analysis_stats", {})
            print("\nСтатистика последнего анализа:")
            print(f"  Вредоносных:        {stats.get('malicious', 0)}")
            print(f"  Подозрительных:     {stats.get('suspicious', 0)}")
            print(f"  Чистых:             {stats.get('harmless', 0)}")
            print(f"  Неопределённых:     {stats.get('undetected', 0)}")
        else:
            print("\nИнформация о файле не найдена (возможно, хеш отсутствует в базе VirusTotal).")

    except requests.exceptions.RequestException as e:
        print(f"Ошибка при выполнении запроса: {e}")
        sys.exit(1)
    except json.JSONDecodeError:
        print("Ошибка при разборе JSON-ответа.")
        sys.exit(1)

if __name__ == "__main__":
    main()
