#!/usr/bin/env python3
"""
Telegram-бот + веб-сервер для выдачи персональных подписок.

- Каждый пользователь получает свою уникальную ссылку.
- Админ может банить, ставить срок действия, смотреть статистику.
- Работает на бесплатном Render / Railway.

Переменные окружения:
  BOT_TOKEN   — токен от @BotFather
  ADMIN_ID    — твой Telegram user_id
  SUB_SOURCE  — откуда брать актуальную подписку (raw github)
  BASE_URL    — публичный URL твоего сервиса (https://xxx.onrender.com)
  PORT        — порт (Render сам ставит)
"""

import os
import json
import logging
import secrets
import threading
from pathlib import Path
from datetime import datetime, timezone, timedelta
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.request import urlopen, Request

from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
from telegram.ext import (
    Application,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

# ======================== НАСТРОЙКИ ========================
BOT_TOKEN = os.getenv("BOT_TOKEN", "")
ADMIN_ID = int(os.getenv("ADMIN_ID", "0"))
SUB_SOURCE = os.getenv(
    "SUB_SOURCE",
    "https://raw.githubusercontent.com/PM-2012/Unlock-sub/main/unlock-incy-sub.json",
)
BASE_URL = os.getenv("BASE_URL", "").rstrip("/")  # https://your-app.onrender.com
PORT = int(os.getenv("PORT", "8080"))

DATA_FILE = Path("users.json")
CACHE_FILE = Path("sub_cache.json")
CACHE_TTL = 300  # секунд

logging.basicConfig(
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    level=logging.INFO,
)
logger = logging.getLogger(__name__)


# ======================== ХРАНИЛИЩЕ ========================
def load_data() -> dict:
    if DATA_FILE.exists():
        try:
            return json.loads(DATA_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"users": {}, "tokens": {}, "banned": []}


def save_data(data: dict) -> None:
    DATA_FILE.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def is_admin(uid: int) -> bool:
    return uid == ADMIN_ID and ADMIN_ID != 0


def make_token() -> str:
    return secrets.token_urlsafe(16)


def get_or_create_token(uid: int, data: dict) -> str:
    """Возвращает существующий токен пользователя или создаёт новый."""
    # ищем существующий токен
    for tok, info in data.get("tokens", {}).items():
        if info.get("user_id") == uid and info.get("active", True):
            return tok
    # создаём новый
    tok = make_token()
    data.setdefault("tokens", {})[tok] = {
        "user_id": uid,
        "created": datetime.now(timezone.utc).isoformat(),
        "expires": None,  # None = бессрочно
        "active": True,
    }
    save_data(data)
    return tok


def user_sub_url(token: str) -> str:
    if BASE_URL:
        return f"{BASE_URL}/sub/{token}"
    return f"(сначала задай BASE_URL) /sub/{token}"


# ======================== КЭШ ПОДПИСКИ ========================
_cache = {"data": None, "ts": 0}


def fetch_subscription() -> bytes:
    now = datetime.now(timezone.utc).timestamp()
    if _cache["data"] and (now - _cache["ts"]) < CACHE_TTL:
        return _cache["data"]
    try:
        req = Request(SUB_SOURCE, headers={"User-Agent": "UnlockSubBot/1.0"})
        with urlopen(req, timeout=30) as r:
            raw = r.read()
        _cache["data"] = raw
        _cache["ts"] = now
        CACHE_FILE.write_bytes(raw)
        return raw
    except Exception as e:
        logger.error(f"Fetch sub failed: {e}")
        if CACHE_FILE.exists():
            return CACHE_FILE.read_bytes()
        raise


# ======================== HTTP-СЕРВЕР ========================
class SubHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        logger.info("%s - %s", self.address_string(), format % args)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path.startswith("/sub/"):
            token = path[5:].strip("/")
            self._serve_sub(token)
        elif path in ("/", "/health"):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"ok")
        else:
            self.send_error(404)

    def _serve_sub(self, token: str):
        data = load_data()
        info = data.get("tokens", {}).get(token)
        if not info or not info.get("active"):
            self.send_error(403, "Invalid or revoked token")
            return
        uid = info["user_id"]
        if uid in data.get("banned", []):
            self.send_error(403, "Banned")
            return
        exp = info.get("expires")
        if exp:
            try:
                if datetime.fromisoformat(exp) < datetime.now(timezone.utc):
                    self.send_error(403, "Subscription expired")
                    return
            except Exception:
                pass
        try:
            body = fetch_subscription()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Profile-Update-Interval", "1")
            self.end_headers()
            self.wfile.write(body)
        except Exception as e:
            logger.error(f"Serve error: {e}")
            self.send_error(502, "Upstream error")


def start_http():
    server = HTTPServer(("0.0.0.0", PORT), SubHandler)
    logger.info(f"HTTP server on :{PORT}")
    server.serve_forever()


# ======================== КОМАНДЫ БОТА ========================
async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if not user:
        return
    data = load_data()
    if user.id in data.get("banned", []):
        await update.message.reply_text("⛔ Доступ запрещён.")
        return

    uid = str(user.id)
    if uid not in data["users"]:
        data["users"][uid] = {
            "username": user.username or "",
            "first_name": user.first_name or "",
            "joined": datetime.now(timezone.utc).isoformat(),
        }
        save_data(data)

    token = get_or_create_token(user.id, data)
    url = user_sub_url(token)

    text = (
        f"👋 Привет, {user.first_name or 'друг'}!\n\n"
        f"Твоя персональная ссылка на подписку:\n"
        f"`{url}`\n\n"
        f"Добавь её в Incy / Hiddify / v2rayNG / Streisand.\n"
        f"Подписка обновляется автоматически."
    )
    kb = []
    if BASE_URL:
        kb.append([InlineKeyboardButton("📋 Открыть ссылку", url=url)])
    await update.message.reply_text(
        text, parse_mode="Markdown", reply_markup=InlineKeyboardMarkup(kb) if kb else None,
        disable_web_page_preview=True,
    )


async def help_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    text = (
        "📖 *Помощь*\n\n"
        "/start — получить свою ссылку\n"
        "/my — показать текущую ссылку\n"
        "/help — это сообщение"
    )
    if is_admin(update.effective_user.id):
        text += (
            "\n\n*Админ:*\n"
            "/stats — статистика\n"
            "/users — последние пользователи\n"
            "/ban <id> — забанить\n"
            "/unban <id> — разбанить\n"
            "/expire <id> <дни> — поставить срок (0 = бессрочно)\n"
            "/revoke <id> — отозвать токен и выдать новый\n"
            "/broadcast <текст> — рассылка"
        )
    await update.message.reply_text(text, parse_mode="Markdown")


async def my(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    data = load_data()
    if user.id in data.get("banned", []):
        await update.message.reply_text("⛔ Доступ запрещён.")
        return
    token = get_or_create_token(user.id, data)
    url = user_sub_url(token)
    await update.message.reply_text(f"Твоя ссылка:\n`{url}`", parse_mode="Markdown")


async def stats(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_admin(update.effective_user.id):
        return
    data = load_data()
    total = len(data.get("users", {}))
    tokens = len(data.get("tokens", {}))
    banned = len(data.get("banned", []))
    await update.message.reply_text(
        f"📊 Пользователей: *{total}*\nТокенов: *{tokens}*\nЗабанено: *{banned}*",
        parse_mode="Markdown",
    )


async def users_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_admin(update.effective_user.id):
        return
    data = load_data()
    users = list(data.get("users", {}).items())[-15:]
    if not users:
        await update.message.reply_text("Пока пусто.")
        return
    lines = []
    for uid, info in reversed(users):
        uname = f"@{info['username']}" if info.get("username") else "—"
        lines.append(f"`{uid}` {uname} {info.get('first_name','')}")
    await update.message.reply_text("👥 *Последние:*\n" + "\n".join(lines), parse_mode="Markdown")


async def ban(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_admin(update.effective_user.id):
        return
    if not context.args:
        await update.message.reply_text("Использование: /ban <user_id>")
        return
    try:
        uid = int(context.args[0])
    except ValueError:
        await update.message.reply_text("Нужен числовой id")
        return
    data = load_data()
    if uid not in data["banned"]:
        data["banned"].append(uid)
        save_data(data)
    await update.message.reply_text(f"Забанен {uid}")


async def unban(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_admin(update.effective_user.id):
        return
    if not context.args:
        await update.message.reply_text("Использование: /unban <user_id>")
        return
    try:
        uid = int(context.args[0])
    except ValueError:
        await update.message.reply_text("Нужен числовой id")
        return
    data = load_data()
    if uid in data["banned"]:
        data["banned"].remove(uid)
        save_data(data)
    await update.message.reply_text(f"Разбанен {uid}")


async def expire(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_admin(update.effective_user.id):
        return
    if len(context.args) < 2:
        await update.message.reply_text("Использование: /expire <user_id> <дни>\n0 = бессрочно")
        return
    try:
        uid = int(context.args[0])
        days = int(context.args[1])
    except ValueError:
        await update.message.reply_text("Оба аргумента должны быть числами")
        return
    data = load_data()
    found = False
    for tok, info in data.get("tokens", {}).items():
        if info.get("user_id") == uid:
            if days <= 0:
                info["expires"] = None
            else:
                info["expires"] = (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()
            found = True
    if found:
        save_data(data)
        msg = f"Срок для {uid} установлен: {days} дн." if days > 0 else f"Срок для {uid} снят (бессрочно)"
        await update.message.reply_text(msg)
    else:
        await update.message.reply_text("Токен пользователя не найден")


async def revoke(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_admin(update.effective_user.id):
        return
    if not context.args:
        await update.message.reply_text("Использование: /revoke <user_id>")
        return
    try:
        uid = int(context.args[0])
    except ValueError:
        await update.message.reply_text("Нужен числовой id")
        return
    data = load_data()
    for tok, info in list(data.get("tokens", {}).items()):
        if info.get("user_id") == uid:
            info["active"] = False
    new_tok = make_token()
    data["tokens"][new_tok] = {
        "user_id": uid,
        "created": datetime.now(timezone.utc).isoformat(),
        "expires": None,
        "active": True,
    }
    save_data(data)
    url = user_sub_url(new_tok)
    await update.message.reply_text(f"Старый токен отозван.\nНовая ссылка для {uid}:\n`{url}`", parse_mode="Markdown")


async def broadcast(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_admin(update.effective_user.id):
        return
    if not context.args:
        await update.message.reply_text("Использование: /broadcast текст")
        return
    text = " ".join(context.args)
    data = load_data()
    sent = failed = 0
    for uid_s in data.get("users", {}):
        uid = int(uid_s)
        if uid in data.get("banned", []):
            continue
        try:
            await context.bot.send_message(chat_id=uid, text=text)
            sent += 1
        except Exception:
            failed += 1
    await update.message.reply_text(f"Готово. Отправлено: {sent}, ошибок: {failed}")


async def unknown(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text("Неизвестная команда. /start или /help")


def main() -> None:
    if not BOT_TOKEN:
        raise SystemExit("BOT_TOKEN не задан")

    t = threading.Thread(target=start_http, daemon=True)
    t.start()

    app = Application.builder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("help", help_cmd))
    app.add_handler(CommandHandler("my", my))
    app.add_handler(CommandHandler("stats", stats))
    app.add_handler(CommandHandler("users", users_cmd))
    app.add_handler(CommandHandler("ban", ban))
    app.add_handler(CommandHandler("unban", unban))
    app.add_handler(CommandHandler("expire", expire))
    app.add_handler(CommandHandler("revoke", revoke))
    app.add_handler(CommandHandler("broadcast", broadcast))
    app.add_handler(MessageHandler(filters.COMMAND, unknown))

    logger.info("Bot + HTTP started")
    app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
