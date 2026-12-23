"""Daily free answers. The visitor address is hashed and never stored."""

import hashlib
import hmac
import json
import os
import threading
from datetime import datetime
from zoneinfo import ZoneInfo

NY = ZoneInfo("America/New_York")

VISITOR_LIMIT = 12
APP_LIMIT = 300
FAIL_LIMIT = 5


def lcai_limit_setting():
    """One daily LCAI ceiling for this app's free answers."""
    raw = (os.environ.get("DAILY_LCAI_LIMIT") or "12").strip()
    try:
        value = float(raw)
    except ValueError:
        return 12.0
    if value < 0:
        return 12.0
    return value

MSG_VISITOR = "You've used today's free answers. Please come back tomorrow."
MSG_APP = "Today's free answers are all used up. Please come back tomorrow."
MSG_FAILS = "Too many answers failed today. Please come back tomorrow."
MSG_STORE = "The checker cannot take a question right now. Try again in a few minutes."


class FreeLimit:
    def __init__(self, data_dir, visitor_limit=VISITOR_LIMIT, app_limit=APP_LIMIT,
                 fail_limit=FAIL_LIMIT, clock=None, lcai_limit=None):
        self.data_dir = data_dir
        self.visitor_limit = int(visitor_limit)
        self.app_limit = int(app_limit)
        self.fail_limit = int(fail_limit)
        if lcai_limit is None:
            lcai_limit = lcai_limit_setting()
        self.lcai_limit = float(lcai_limit)
        self.clock = clock or (lambda: datetime.now(NY))
        self._lock = threading.Lock()
        os.makedirs(data_dir, exist_ok=True)

    def _day(self):
        moment = self.clock()
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=NY)
        else:
            moment = moment.astimezone(NY)
        return moment.strftime("%Y-%m-%d")

    def _key_path(self):
        return os.path.join(self.data_dir, "limit-key")

    def _store_path(self):
        return os.path.join(self.data_dir, "free-limit.json")

    def _load_key(self):
        path = self._key_path()
        if not os.path.exists(path):
            key = os.urandom(32)
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                os.write(fd, key)
            finally:
                os.close(fd)
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
            return key
        with open(path, "rb") as fh:
            key = fh.read()
        if len(key) < 16:
            raise OSError("limit key unreadable")
        return key

    def _hash(self, visitor, key):
        return hmac.new(key, str(visitor).encode("utf-8"), hashlib.sha256).hexdigest()

    def _blank(self, day):
        return {"day": day, "app": 0, "lcai": 0.0, "visitors": {}}

    def _read(self):
        path = self._store_path()
        if not os.path.exists(path):
            return self._blank(self._day())
        with open(path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        if not isinstance(raw, dict) or not isinstance(raw.get("visitors"), dict):
            raise ValueError("damaged")
        try:
            app = int(raw.get("app") or 0)
            lcai = float(raw.get("lcai") or 0)
        except (TypeError, ValueError):
            raise ValueError("damaged")
        if raw.get("day") != self._day():
            return self._blank(self._day())
        raw["app"] = app
        raw["lcai"] = lcai
        return raw

    def _write(self, rec):
        path = self._store_path()
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(rec, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)

    def reserve(self, visitor):
        """Take one turn before the answer is sent. The lock covers the check and the raise."""
        with self._lock:
            try:
                key = self._load_key()
                rec = self._read()
                hid = self._hash(visitor, key)
                person = rec["visitors"].get(hid) or {"used": 0, "fails": 0}
                fails = int(person.get("fails") or 0)
                used = int(person.get("used") or 0)
                if fails >= self.fail_limit:
                    return None, MSG_FAILS
                if used >= self.visitor_limit:
                    return None, MSG_VISITOR
                if int(rec["app"]) >= self.app_limit:
                    return None, MSG_APP
                person["used"] = used + 1
                person["fails"] = fails
                rec["visitors"][hid] = person
                rec["app"] = int(rec["app"]) + 1
                self._write(rec)
            except (OSError, ValueError, TypeError):
                return None, MSG_STORE
            return {"visitor": hid, "day": rec["day"], "counted_app": True}, ""

    def finish(self, token, sent, ok):
        """Give the visitor's turn back when nothing was sent or no answer came.
        The app total stays once a job was really sent."""
        if not token:
            return
        with self._lock:
            try:
                rec = self._read()
                if token.get("day") != rec.get("day"):
                    return
                hid = token["visitor"]
                person = rec["visitors"].get(hid) or {"used": 0, "fails": 0}
                if not sent:
                    if token.get("counted_app") and rec["app"] > 0:
                        rec["app"] -= 1
                    if person["used"] > 0:
                        person["used"] -= 1
                elif not ok:
                    if person["used"] > 0:
                        person["used"] -= 1
                    person["fails"] = int(person.get("fails") or 0) + 1
                rec["visitors"][hid] = person
                self._write(rec)
            except (OSError, ValueError, TypeError):
                return

    def remaining(self, visitor):
        with self._lock:
            try:
                key = self._load_key()
                rec = self._read()
                person = rec["visitors"].get(self._hash(visitor, key)) or {"used": 0}
                return max(0, self.visitor_limit - int(person.get("used") or 0))
            except (OSError, ValueError, TypeError):
                return 0

    def snapshot(self):
        """Counts only. No address."""
        with self._lock:
            rec = self._read()
            return {"day": rec["day"], "app": rec["app"], "people": len(rec["visitors"])}

    def _lcai_over(self, rec, fee):
        """The answer count is reserve's job. 300 means 300, so a fee is not refused for it."""
        spent = float(rec.get("lcai") or 0)
        if spent >= self.lcai_limit:
            return True
        return spent + float(fee) > self.lcai_limit + 1e-9

    def fee_block(self, fee):
        """Plain words when the next fee does not fit. Does not record it."""
        with self._lock:
            try:
                rec = self._read()
            except (OSError, ValueError, TypeError):
                return MSG_STORE
            if self._lcai_over(rec, fee):
                return MSG_APP
            return ""

    def take_fee(self, fee):
        """Record the fee of a job that is about to open, or return the plain words."""
        with self._lock:
            try:
                rec = self._read()
                if self._lcai_over(rec, fee):
                    return MSG_APP
                rec["lcai"] = float(rec.get("lcai") or 0) + float(fee)
                self._write(rec)
            except (OSError, ValueError, TypeError):
                return MSG_STORE
            return ""

    def refund_fee(self, fee):
        """Give a fee back when no job was opened."""
        with self._lock:
            try:
                rec = self._read()
                rec["lcai"] = max(0.0, float(rec.get("lcai") or 0) - float(fee))
                self._write(rec)
            except (OSError, ValueError, TypeError):
                return

    def lcai_spent(self):
        with self._lock:
            rec = self._read()
            return float(rec.get("lcai") or 0)
