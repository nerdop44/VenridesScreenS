from odoo import fields, http
from odoo.http import request

from .api_common import (
    bearer_user,
    can_access_company,
    client_ip,
    company_or_404,
    device_or_404,
    error,
    is_master,
    json_response,
    payload,
    role_of,
)


class VScreenSDeviceController(http.Controller):

    @http.route("/devices/<string:device_uuid>/config", type="http", auth="public", methods=["GET", "OPTIONS"], csrf=False, cors="*", save_session=False)
    def device_config(self, device_uuid, **kwargs):
        device = device_or_404(device_uuid)
        if not device:
            return error(404, "Dispositivo no registrado")
        if not device.company_id:
            return error(404, "Dispositivo no vinculado a una empresa")
        device.register_ping(request.httprequest.headers.get("X-Forwarded-For", request.httprequest.remote_addr))
        return json_response(device.company_id.device_config(device))

    @http.route("/devices/<string:device_uuid>/ack-alert", type="http", auth="public", methods=["POST", "OPTIONS"], csrf=False, cors="*", save_session=False)
    def ack_alert(self, device_uuid, **kwargs):
        device = device_or_404(device_uuid)
        if not device or not device.company_id:
            return error(404, "Dispositivo no registrado")
        data = payload()
        alert_id = data.get("alert_id") or request.httprequest.args.get("alert_id")
        if not alert_id:
            return error(400, "alert_id requerido")
        msg = request.env["vscreens.message"].sudo().browse(int(alert_id)).exists()
        if msg and msg.is_alert and msg.company_id.id == device.company_id.id:
            msg.sudo().write({"is_read": True})
        return json_response({"status": "ok"})

    @http.route("/devices/<string:device_uuid>/video-error", type="http", auth="public", methods=["POST", "OPTIONS"], csrf=False, cors="*", save_session=False)
    def report_video_error(self, device_uuid, **kwargs):
        device = device_or_404(device_uuid)
        if not device:
            return error(404, "Dispositivo no registrado")
        data = payload()
        title = (data.get("title") or "Video").strip()[:120]
        url = (data.get("url") or "").strip()[:240]
        reason = (data.get("reason") or "Error de reproducción").strip()[:200]
        summary = f"[{reason}] {title}" + (f" ({url})" if url else "")
        device.sudo().write({
            "last_video_error": summary[:500],
            "last_video_error_at": fields.Datetime.now(),
        })
        return json_response({"status": "ok"})

    @http.route("/devices/validate-code", type="http", auth="public", methods=["POST", "OPTIONS"], csrf=False, cors="*", save_session=False)
    def validate_code(self, **kwargs):
        ip = client_ip()
        if request.env["vscreens.request.log"].sudo().is_limited(ip, "validate_code", 15, 300):
            return error(429, "Demasiados intentos de vinculación. Espere unos minutos.")
        code = request.httprequest.args.get("code") or payload().get("code")
        device_uuid = request.httprequest.args.get("device_uuid") or payload().get("device_uuid")
        if not code or not device_uuid:
            return error(400, "Código y device_uuid son obligatorios")
        ok, result = request.env["vscreens.registration.code"].sudo().validate_for_device(
            code, device_uuid, ip
        )
        if not ok:
            return error(result.get("status", 400), result.get("detail", "Error"))
        return json_response(result)

    @http.route("/devices/generate-code", type="http", auth="public", methods=["POST", "OPTIONS"], csrf=False, cors="*", save_session=False)
    def generate_code(self, **kwargs):
        user = bearer_user()
        if not user:
            return error(401, "No autenticado")
        company_id = request.httprequest.args.get("company_id") or payload().get("company_id")
        company = company_or_404(company_id) if company_id else company_or_404(user.vscreens_company_id.id if user.vscreens_company_id else 0)
        if not company:
            return error(404, "Empresa no encontrada")
        if not can_access_company(user, company):
            return error(403, "No autorizado")
        result = request.env["vscreens.registration.code"].sudo().generate_for_company(company)
        return json_response(result)

    @http.route("/devices/<string:device_uuid>/rename", type="http", auth="public", methods=["PATCH", "POST", "OPTIONS"], csrf=False, cors="*", save_session=False)
    def rename_device(self, device_uuid, **kwargs):
        user = bearer_user()
        device = device_or_404(device_uuid)
        if not user or not device:
            return error(404, "Dispositivo no encontrado")
        if not can_access_company(user, device.company_id) or not (is_master(user) or role_of(user) == "admin_empresa"):
            return error(403, "No autorizado")
        data = payload()
        name = (data.get("name") or "").strip()
        if not name:
            return error(400, "Nombre requerido")
        device.sudo().write({"name": name})
        return json_response({"status": "success", "name": device.name})

    @http.route("/diag/ping", type="http", auth="public", methods=["POST", "OPTIONS"], csrf=False, cors="*", save_session=False)
    def send_ping(self, **kwargs):
        user = bearer_user()
        device_uuid = request.httprequest.args.get("uuid") or payload().get("uuid")
        device = device_or_404(device_uuid) if device_uuid else None
        if not user:
            return error(401, "No autenticado")
        if not device:
            return error(404, "Dispositivo no encontrado")
        if not can_access_company(user, device.company_id):
            return error(403, "No tiene permiso sobre este dispositivo")
        device.action_ping()
        return json_response({"status": "ping_sent", "uuid": device.uuid})

    @http.route("/admin/devices/", type="http", auth="public", methods=["GET", "POST", "OPTIONS"], csrf=False, cors="*", save_session=False)
    def admin_devices(self, **kwargs):
        user = bearer_user()
        if not user:
            return error(401, "No autenticado")
        if request.httprequest.method == "GET":
            if is_master(user):
                domain = []
            elif user.vscreens_company_id:
                domain = [("company_id", "=", user.vscreens_company_id.id)]
            else:
                return json_response([])
            devices = request.env["vscreens.device"].sudo().search(domain)
            return json_response([device.api_dict() for device in devices])
        if not is_master(user):
            return error(403, "No autorizado")
        data = payload()
        device_uuid = (data.get("uuid") or "").strip()
        company = company_or_404(data.get("company_id"))
        if not device_uuid or not company:
            return error(400, "UUID y company_id son requeridos")
        device = device_or_404(device_uuid)
        if device:
            device.sudo().write({"company_id": company.id, "name": data.get("name") or device.name})
        else:
            device = request.env["vscreens.device"].sudo().create({
                "uuid": device_uuid,
                "company_id": company.id,
                "name": data.get("name") or f"TV-{device_uuid[:8]}",
            })
        return json_response({"message": "Dispositivo vinculado correctamente", "uuid": device.uuid})

    @http.route("/admin/devices/<string:device_uuid>", type="http", auth="public", methods=["PATCH", "POST", "DELETE", "OPTIONS"], csrf=False, cors="*", save_session=False)
    def admin_device_detail(self, device_uuid, **kwargs):
        user = bearer_user()
        device = device_or_404(device_uuid)
        if not user or not device:
            return error(404, "Dispositivo no encontrado")
        if not can_access_company(user, device.company_id):
            return error(403, "No tiene permiso para editar este dispositivo")
        if request.httprequest.method == "DELETE":
            if not (is_master(user) or role_of(user) == "admin_empresa"):
                return error(403, "No autorizado")
            device.sudo().unlink()
            return json_response({"message": "Dispositivo eliminado correctamente"})
        data = payload()
        name = (data.get("name") or "").strip()
        if not name:
            return error(400, "Nombre requerido")
        device.sudo().write({"name": name})
        return json_response({"message": "Dispositivo actualizado correctamente"})

    @http.route("/admin/devices/<string:device_uuid>/status", type="http", auth="public", methods=["PATCH", "POST", "OPTIONS"], csrf=False, cors="*", save_session=False)
    def admin_device_status(self, device_uuid, **kwargs):
        user = bearer_user()
        device = device_or_404(device_uuid)
        if not user or not device:
            return error(404, "Dispositivo no encontrado")
        if not can_access_company(user, device.company_id) or not (is_master(user) or role_of(user) == "admin_empresa"):
            return error(403, "No autorizado")
        raw = request.httprequest.args.get("is_active", "true").lower()
        is_active = raw in ("1", "true", "yes")
        device.sudo().write({"is_active": is_active})
        return json_response({"message": "Estatus actualizado", "is_active": is_active})

    @http.route("/admin/debug/stats", type="http", auth="public", methods=["GET", "OPTIONS"], csrf=False, cors="*", save_session=False)
    def debug_stats(self, **kwargs):
        user = bearer_user()
        if not user or not is_master(user):
            return error(403, "No autorizado")
        devices = request.env["vscreens.device"].sudo().search([])
        companies = request.env["vscreens.company"].sudo().search([])
        return json_response({
            "total_devices": len(devices),
            "total_companies": len(companies),
            "devices": [{"id": d.id, "uuid": d.uuid, "name": d.name, "company_id": d.company_id.id} for d in devices],
            "companies": [{"id": c.id, "name": c.name} for c in companies],
        })

    @http.route("/diag/status", type="http", auth="public", methods=["GET", "OPTIONS"], csrf=False, cors="*", save_session=False)
    def diag_status(self, **kwargs):
        user = bearer_user()
        res = {"status": "healthy"}
        if user and is_master(user):
            Company = request.env["vscreens.company"].sudo()
            User = request.env["res.users"].sudo()
            Device = request.env["vscreens.device"].sudo()
            res["db"] = {
                "companies": Company.search_count([]),
                "users": User.search_count([]),
                "devices": Device.search_count([]),
            }
        return json_response(res)

    @http.route("/support/unread-count", type="http", auth="public", methods=["GET", "OPTIONS"], csrf=False, cors="*", save_session=False)
    def unread_count(self, **kwargs):
        user = bearer_user()
        if not user:
            return json_response({"count": 0})
        domain = [("status", "in", ("open", "in_progress"))]
        if not is_master(user):
            domain.append(("user_id", "=", user.id))
        count = request.env["vscreens.ticket"].sudo().search_count(domain)
        return json_response({"count": count})

    @staticmethod
    def _extract_yt_videos(html_text, limit=12):
        import json
        import re

        match = re.search(r"var ytInitialData\s*=\s*(\{.*?\});</script>", html_text, re.DOTALL)
        if not match:
            return []
        try:
            data = json.loads(match.group(1))
        except Exception:  # noqa: BLE001
            return []

        results = []
        seen = set()

        def walk(node):
            if len(results) >= limit or not isinstance(node, (dict, list)):
                return
            if isinstance(node, list):
                for item in node:
                    walk(item)
                return
            vr = node.get("videoRenderer") or node.get("compactVideoRenderer")
            if isinstance(vr, dict) and vr.get("videoId"):
                vid = vr["videoId"]
                if vid not in seen:
                    seen.add(vid)
                    title_obj = vr.get("title") or {}
                    title = title_obj.get("simpleText") or "".join(
                        r.get("text", "") for r in (title_obj.get("runs") or [])
                    )
                    chan_obj = vr.get("ownerText") or vr.get("shortBylineText") or vr.get("longBylineText") or {}
                    channel = chan_obj.get("simpleText") or "".join(
                        r.get("text", "") for r in (chan_obj.get("runs") or [])
                    )
                    dur_obj = vr.get("lengthText") or {}
                    duration = dur_obj.get("simpleText") or ""
                    results.append({
                        "videoId": vid,
                        "title": title or "Video de YouTube",
                        "channel": channel or "",
                        "duration": duration,
                        "thumbnail": f"https://i.ytimg.com/vi/{vid}/hqdefault.jpg",
                    })
            for val in node.values():
                if isinstance(val, (dict, list)):
                    walk(val)

        walk(data)
        return results

    @http.route("/tv/youtube-search", type="http", auth="public", methods=["GET", "OPTIONS"], csrf=False, cors="*", save_session=False)
    def tv_youtube_search(self, **kwargs):
        import urllib.parse
        import urllib.request

        q = (request.httprequest.args.get("q") or "").strip()
        if not q:
            return json_response({"items": []})
        url = "https://www.youtube.com/results?search_query=" + urllib.parse.quote_plus(q)
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
                "Accept-Language": "es-ES,es;q=0.9,en;q=0.8",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                html_text = resp.read().decode("utf-8", errors="ignore")
            return json_response({"items": self._extract_yt_videos(html_text, limit=12)})
        except Exception as exc:  # noqa: BLE001
            return json_response({"items": [], "error": str(exc)})

    @http.route("/tv/youtube-related", type="http", auth="public", methods=["GET", "OPTIONS"], csrf=False, cors="*", save_session=False)
    def tv_youtube_related(self, **kwargs):
        import urllib.parse
        import urllib.request

        vid = (request.httprequest.args.get("v") or "").strip()
        if not vid:
            return json_response({"items": []})
        url = "https://www.youtube.com/watch?v=" + urllib.parse.quote_plus(vid)
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
                "Accept-Language": "es-ES,es;q=0.9,en;q=0.8",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                html_text = resp.read().decode("utf-8", errors="ignore")
            items = [item for item in self._extract_yt_videos(html_text, limit=10) if item["videoId"] != vid]
            return json_response({"items": items})
        except Exception as exc:  # noqa: BLE001
            return json_response({"items": [], "error": str(exc)})
