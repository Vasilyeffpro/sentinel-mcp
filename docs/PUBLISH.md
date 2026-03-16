# Инструкция по публикации на PyPI

## 1. Получите токен PyPI

1. Зайдите на https://pypi.org/manage/account/token/
2. Нажмите "Add API token"
3. Введите имя токена (например: `sentinel-mcp`)
4. Скопируйте токен (начинается с `pypi-...`)

## 2. Настройте .pypirc (опционально)

Создайте файл `~/.pypirc`:

```ini
[pypi]
username = __token__
password = pypi-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
```

## 3. Соберите пакет

```bash
cd D:\Navigator\sentinel-mcp
python -m build
```

## 4. Опубликуйте на PyPI

```bash
# С токеном в командной строке
python -m twine upload dist/* -u __token__ -p pypi-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx

# Или если настроен .pypirc
python -m twine upload dist/*
```

## 5. Проверьте установку

```bash
pip install sentinel-mcp
sentinel --version
```

## Тестовый сервер (TestPyPI)

Для тестирования используйте TestPyPI:

```bash
# Получите токен на https://test.pypi.org/manage/account/token/
python -m twine upload --repository testpypi dist/*

# Установка из TestPyPI
pip install --index-url https://test.pypi.org/simple/ sentinel-mcp
```

## GitHub Release

1. Зайдите на https://github.com/Vasilyeffpro/sentinel-mcp/releases
2. Нажмите "Draft a new tag"
3. Введите версию: `v0.1.0-alpha`
4. Добавьте описание изменений
5. Прикрепите файлы из `dist/`
6. Нажмите "Publish release"
