"""Kullanıcıya gösterilebilir hatalar. Her hata: ne oldu + ne yapmalı."""
from __future__ import annotations


class AppError(Exception):
    """Arayüzde başlık/ipucu olarak gösterilen temel hata."""

    code = "error"
    title = "Beklenmeyen hata"
    hint = "Ayrıntılar için Kayıtlar sayfasına bakın."

    def __init__(self, detail: str = "", hint: str | None = None) -> None:
        super().__init__(detail or self.title)
        self.detail = detail
        if hint is not None:
            self.hint = hint


class AuthError(AppError):
    code = "auth"
    title = "Kullanıcı adı veya şifre kabul edilmedi"
    hint = "Bilgileri düzenleyip tekrar deneyin. Bazı cihazlar art arda hatalı girişte kısa süre kilitlenir."


class ConnectTimeout(AppError):
    code = "timeout"
    title = "Cihaza ulaşılamadı"
    hint = "IP adresini, portu ve kabloyu kontrol edin. Bilgisayarınız cihazla aynı ağda mı?"


class HostKeyChanged(AppError):
    code = "hostkey"
    title = "Cihazın SSH kimliği değişmiş"
    hint = (
        "Cihaz değiştirildiyse veya fabrika ayarına döndürüldüyse bu normaldir. "
        "Emin değilseniz bağlanmayın; araya giren başka bir cihaz olabilir."
    )


class SshNegotiationError(AppError):
    code = "sshalgo"
    title = "SSH bağlantısı kurulamadı"
    hint = "Portta SSH servisi çalışmıyor olabilir. Cihaz destekliyorsa Telnet deneyin."


class SerialPortError(AppError):
    code = "serial"
    title = "COM port açılamadı"
    hint = "USB-konsol kablosunu kontrol edip COM listesini yenileyin."


class ConsoleSilent(AppError):
    code = "silent"
    title = "Konsoldan yanıt gelmiyor"
    hint = ("Sırayla kontrol edin: switch açık ve açılışı bitmiş mi (1-3 dakika sürebilir), kablo CONSOLE yazan porta mı takılı, "
            "doğru COM port mu seçili, kablo bu markaya uygun mu.")


class ConsoleGarbled(AppError):
    code = "baud"
    title = "Konsol hızı (baud) uyuşmuyor"
    hint = "Hızı Otomatik yapın veya 9600 / 115200 seçeneklerini deneyin."


class NeedsAdmin(AppError):
    code = "admin"
    title = "Yönetici yetkisi gerekiyor"
    hint = "Uygulamayı yönetici olarak yeniden başlatın. Yetki istemiyorsanız konsol kablosuyla kurulum yapabilirsiniz."


class NpcapMissing(AppError):
    code = "npcap"
    title = "Npcap kurulu değil"
    hint = "Dinleme için npcap.com adresinden Npcap kurun. Kurmadan da fabrika adresi taraması, DHCP veya konsol yöntemini kullanabilirsiniz."


class NetworkToolError(AppError):
    code = "netsh"
    title = "Ağ kartı ayarı yapılamadı"
    hint = "Ağ kartının takılı ve etkin olduğunu kontrol edin."


class ReadTimeoutError(AppError):
    code = "stuck"
    title = "Cihaz yanıtı yarım kaldı"
    hint = "Marka profili yanlış seçilmiş olabilir veya cihaz beklenmeyen bir soru soruyor."


class PrivilegeError(AppError):
    code = "privilege"
    title = "Bu kullanıcının yetkisi yetersiz"
    hint = "Yönetici seviyesinde bir kullanıcı veya enable şifresi girin."


class VendorMismatch(AppError):
    code = "vendor"
    title = "Seçilen marka bu cihazla uyuşmuyor"
    hint = "Cihazı düzenleyip doğru marka profilini seçin."


class CommandRejected(AppError):
    code = "rejected"
    title = "Cihaz komutu reddetti"
    hint = "Model/sürüm farkı olabilir. Cihaz sayfasındaki Komut Lehçesi ayarlarını kontrol edin."


class SaveError(AppError):
    code = "save"
    title = "Kalıcı kayıt doğrulanamadı"
    hint = "Ayarlar şu an çalışıyor olabilir ama cihaz yeniden başlarsa kaybolabilir. Kaydetme komutu lehçesini kontrol edin."


class Refused(AppError):
    """Kullanıcı onayı eksik veya geçersiz; cihaza hiçbir şey gönderilmedi."""

    code = "refused"
    title = "İşlem yapılmadı"
    hint = ""


class Unsupported(AppError):
    code = "unsupported"
    title = "Bu işlem bu cihazda desteklenmiyor"
    hint = ""


class ProfileError(AppError):
    code = "profile"
    title = "Marka profili hatalı"
    hint = "YAML dosyasını kontrol edin."
