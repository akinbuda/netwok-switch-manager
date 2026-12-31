# Windows test listesi

Sırayla gidin: 1-4 cihaz gerektirmez, 5-7 yedek bir switch ister. Her satıra **Geçti / Kaldı / Denenmedi** yazın.
Kalan satırlarda ekran görüntüsü ve kayıt dosyasını da ekleyin: `%LOCALAPPDATA%\SwitchAraci\logs\uygulama.log`

> 5. bölümdeki ağ testlerini şirket ağına bağlı bir kartta **yapmayın**. Bilgisayarı kablo ile yalnızca test switch'ine bağlayın.

Bilgisayar: Windows sürümü ______ | Npcap var/yok ______ | WebView2 var/yok ______ | Antivirüs ______ | USB-konsol çipi ______

## 1. Paket

| No | Yapılacak | Beklenen | Sonuç |
|---|---|---|---|
| 1.1 | `paketle.bat` dosyasına çift tıklayın | Sonda `SONUÇ: BAŞARILI` ve `Hazır: ...zip` yazar | |
| 1.2 | Raporda *Şifre kasası*, *Ağ kartları*, *Masaüstü penceresi* satırları | Üçü de `[TAMAM]`, `[ATLANDI]` değil | |
| 1.3 | ZIP'i **Python kurulu olmayan** bir bilgisayarda açıp `SwitchAraci.exe` çalıştırın | Siyah pencere olmadan uygulama penceresi açılır | |
| 1.4 | Klasörü adında boşluk ve Türkçe harf olan bir yere taşıyın (`C:\Saha Araçları\`) | Aynı şekilde açılır | |
| 1.5 | İnterneti kapatıp açın | Aynı şekilde açılır, sayfalar bozulmaz | |

## 2. Simülasyon (`Simulasyon.bat`)

| No | Yapılacak | Beklenen | Sonuç |
|---|---|---|---|
| 2.1 | *Tümüne bağlan* | 12 cihaz *Bağlandı*, 2 örnek kayıt bilerek hatalı | |
| 2.2 | *Teşhis* > MAC ara: `44:19:b6` | 12 satır, hepsi *Bu porta takılı*; uplink'ler ayrı bölümde | |
| 2.3 | *Toplu işlem* > VLAN 66 ekle, tüm cihazlar | Önce tek cihaz, onaydan sonra kalanlar; sonunda 12 cihaz tamam | |
| 2.4 | *Cihaz ekle*: IP `127.0.9.9`, herhangi bir marka, Kaydet | Cihaz listeye eklenir (403 veya "Geçersiz kaynak" çıkmaz) | |
| 2.5 | Aynı cihazı düzenleyin, sonra silin | İkisi de çalışır | |
| 2.7 | Bir HP kartı > *Teşhis ve loop* > *Loop oluştur (koruma kapalı)*, sonra *Loop kontrolü* | 10 ve 11 kırmızı yanar, *Loop tespit edildi* yazar; *Kabloyu çıkar* sonrası temiz | |
| 2.6 | Sağ üstteki ay simgesi, sonra programı kapatıp açın | Tema değişir ve hatırlanır | |

## 3. Dosya indirme ve yükleme (pencere içinden)

| No | Yapılacak | Beklenen | Sonuç |
|---|---|---|---|
| 3.1 | *Envanter (Excel)* | Kaydetme penceresi açılır, dosya Excel'de hatasız açılır | |
| 3.2 | *Envanter (CSV)* çift tıkla açılır | Sütunlar ayrı, Türkçe harfler doğru | |
| 3.3 | Bir cihazda *Yedek al*, yedeği indirin | Dosya iner, içi doludur | |
| 3.4 | *Portlar* > Excel indir, bir açıklamayı değiştirin, *Toplu işlem*'den yükleyin | `1/0/5` gibi port adları tarihe dönmemiş; önizlemede yalnızca değişen satır | |
| 3.5 | Dosyada bir VLAN'ı `5000` yapıp yükleyin | Satır numaralı hata, hiçbir satır alınmaz | |

## 4. Kapanış, yetki ve eksik bileşen

| No | Yapılacak | Beklenen | Sonuç |
|---|---|---|---|
| 4.1 | Pencereyi kapatın, Görev Yöneticisi'ne bakın | 5-10 sn içinde `SwitchAraci.exe` kalmaz | |
| 4.2 | Gerçek modda bir cihaz ekleyip programı kapatıp açın | Cihaz listede, şifre yeniden sorulmaz | |
| 4.3 | *Denetim Masası > Kimlik Bilgileri Yöneticisi > Windows Kimlik Bilgileri* | `SwitchAraci` kaydı vardır; cihaz silinince o kayıt da gider | |
| 4.4 | *İlk kurulum* > yönetici olarak aç > UAC'de **Hayır** | "Yönetici izni verilmedi", program çalışmaya devam eder | |
| 4.5 | Aynısı, UAC'de **Evet** | Yeni pencere açılır, eskisi kapanır, cihaz listesi aynıdır, *Yönetici yetkisi: Var* | |
| 4.6 | Npcap yokken *İlk kurulum* | Yalnızca *Hattı dinle* kapalı, nedeni yazılı; diğer adımlar çalışır | |
| 4.7 | `SwitchAraci.exe --browser` | Tarayıcıda açılır, üstte *Uygulamayı kapat* vardır ve programı kapatır | |

## 5. Ağ kartı ve temizlik (yönetici, yalnızca test switch'i bağlı)

Her testten **önce ve sonra** bir komut isteminde çalıştırıp çıktıları saklayın:

```bat
ipconfig /all > once.txt
netsh advfirewall firewall show rule name="Switch Araci DHCP (gecici)" >> once.txt
```

(sonrasında `sonra.txt`)

| No | Yapılacak | Beklenen | Sonuç |
|---|---|---|---|
| 5.1 | *İlk kurulum* kart listesi | Doğru kartlar, doğru IP, bağlı/bağlı değil bilgisi doğru | |
| 5.2 | Kart **otomatik IP** (DHCP) iken *Tara*, bitince `ipconfig /all` | Eklenen adres yok, *DHCP Etkin: Evet* aynen duruyor | |
| 5.3 | Kart **sabit IP** iken *Tara*, bitince `ipconfig /all` | Sabit IP, maske, ağ geçidi ve DNS aynen duruyor | |
| 5.4 | Npcap kurulu, *Dinle* | LLDP/CDP konuşan switch görünür | |
| 5.5 | Fabrika ayarlı switch ile *DHCP başlat*, sonra *Durdur* | Adres verilir; durunca geçici IP ve güvenlik duvarı kuralı kalkar | |
| 5.6 | Kart çalışan bir ağa bağlı görünürken *DHCP başlat* (yalnızca izinli bir test ağında) | **Başlamaz**, nedenini yazar | |
| 5.7 | DHCP açıkken pencereyi kapatın | `sonra.txt`, `once.txt` ile aynı; kural yok ("No rules match" / "Belirtilen ölçütlere uyan kural yok") | |
| 5.8 | DHCP açıkken Görev Yöneticisi'nden programı **sonlandırın**, sonra yeniden açın | *İlk kurulum* sayfasında kaldırma düğmesi çıkar; basınca her şey temizlenir | |

## 6. Konsol (COM port)

| No | Yapılacak | Beklenen | Sonuç |
|---|---|---|---|
| 6.1 | Kablo takılı değilken *Konsoldan kur* | "COM port bulunamadı", çökme yok | |
| 6.2 | Kabloyu takıp *Listeyi yenile* | COM port ve çip adı (CH340, FTDI, Prolific...) görünür | |
| 6.3 | Hız otomatik, switch'e bağlanın | Hız bulunur, oturum açılır | |
| 6.4 | Aynı port PuTTY'de açıkken deneyin | Portun başka programda açık olduğunu söyler | |
| 6.5 | Bağlıyken USB kabloyu çekin | Anlaşılır hata, program donmaz | |
| 6.6 | Sihirbazla ad + IP + kullanıcı + SSH kurun | Önizleme, uygulama, yeniden bağlanma, kaydetme adımları *Tamam* | |
| 6.6b | Sihirbazda *IP verme* + yalnızca cihaz adı | IP alanları gizlenir; önizlemede IP komutu yok; sonuç *Switch kuruldu* | |
| 6.6c | Sihirbazda *Düz switch yap*, *Kaldır, tam aptal mod* | Uyarı kutusu işaretlenmeden uygulanmaz; sonunda VLAN 1 dışında VLAN ve yönetim IP'si kalmaz | |
| 6.6d | Cihaz sayfası, *Aptal mod ve sıfırlama*, *Fabrika ayarına sıfırla* | Yanlış ad yazınca sıfırlamaz; doğru adla yedek alır, switch yeniden başlar | |
| 6.6e | Cihaz sayfası, *Koruma*, STP için *Aç* | Komut önizlemede görünür, onaydan sonra rozet *Açık* olur, gerçek cihazda `show spanning-tree` de açık gösterir | |
| 6.7 | Switch'i elektrikten çekip takın | Yeni IP ile SSH'tan bağlanılır | |

## 7. Gerçek cihaz (kritik olmayan bir switch)

Her marka için ayrı doldurun. Marka/model/yazılım: ______________________

| No | Yapılacak | Beklenen | Sonuç |
|---|---|---|---|
| 7.1 | *Bağlan* | Model, sürüm, seri no, tüm portlar ve VLAN'lar doğru | |
| 7.2 | *Teşhis* sekmesi | Komşular ve MAC tablosu cihazdakiyle aynı | |
| 7.3 | Boş bir portun açıklamasını değiştirin, uygulayın | Fark yalnızca o satırı gösterir, *Doğrulandı* yazar | |
| 7.4 | Kaydetmeden switch'i yeniden başlatın | Açıklama eski haline döner | |
| 7.5 | 7.3'ü tekrarlayıp *Kalıcı kaydet*, yeniden başlatın | Açıklama korunur (Huawei'de `[Y/N]` sorusu takılmaz) | |
| 7.6 | Test VLAN'ı ekleyin, boş porta access, başka boş porta trunk verin | Cihazda elle bakınca aynı | |
| 7.7 | Bir bilgisayarın MAC'ini *Teşhis*'te arayın | Gerçekten takılı olduğu port çıkar | |
| 7.8 | PoE veren bir porta tıklayın | Kartta PoE durumu, watt, hız ve takılı cihaz doğru | |
| 7.9 | Kullanımda olmayan switch'te firmware dosyasını ekleyip yükleyin (konsol takılı, program yönetici) | Dosya yüklenir, switch hâlâ eski sürümde | |
| 7.10 | *Yeni sürümle yeniden başlat* | Yeni sürümle açılır, ayarlar aynı kalır | |
| 7.11 | Cihaz sayfası açıkken bir kabloyu çıkarıp takın | Port ışığı birkaç saniyede kendiliğinden değişir | |
| 7.12 | *Cihaz ekle* sayfasında *Ara* | Ağdaki switch'ler listelenir, işaretlenenler eklenir | |
| 7.13 | Yedek alın, bir portun VLAN'ını değiştirip kaydedin, yedeği *Geri yükle* | Port eski VLAN'ına döner | |
| 7.14 | *Kayıtlardaki loop izlerini sil* | Kayıtlar silinir, switch yeniden başlamaz | |
| 7.15 | Aptal mod, *Sabit IP'yi kaldır, DHCP'den alsın* (kritik olmayan switch) | Switch yeni adresinde bulunur | |
| 7.16 | *VLAN'lar* sekmesinde VLAN ekleyip boş bir portu etiketsiz yapın, sonra VLAN'ı silin | VLAN ve port switch'te değişir, silince port VLAN 1'e döner | |
| 7.17 | *Portlar* sekmesinde iki boş port işaretleyip açıklama yazın | İki portta da açıklama görünür | |
| 7.18 | *Port grubu* sekmesinde kablosuz iki boş portla grup kurun, sonra silin | Grup listede görünür, silinince ikinci port kapalı kalır | |
| 7.19 | *Kullanıcı ve SNMP* sekmesinde SNMP topluluğu ekleyip silin | Switch'in ayarında görünür ve kaybolur | |
| 7.20 | *Switch'i yeniden başlat* (kullanımda olmayan switch) | Switch kapanıp açılır, program "yeniden başladı" yazar | |
| 7.21 | *Ayarlar* > *Deneme bildirimi gönder* | Ekranın sağ altında "Switch Aracı" bildirimi çıkar | |
| 7.22 | Bildirimleri açın, izlenen (trunk) bir portun kablosunu çekin | En geç 2-3 dakikada bildirim gelir, takınca "yeniden bağlı" yazar | |
| 7.23 | Kameralı portta *Takılı cihazı yeniden başlat* | Kamera kapanıp açılır, PoE açık kalır | |
| 7.24 | Boş bir kablo takılı portta *Kablo testi* | Uzunluk veya kopukluk yazar; reddedilirse hata metnini paylaşın | |
| 7.25 | *Trafik* sekmesi açıkken büyük bir dosya kopyalayın | Doğru portun çizgisi yükselir | |
| 7.26 | Boş bir portta *Port güvenliği: en çok 1*, sonra iki farklı bilgisayarı sırayla takın | İkincisi engellenir. Sonra güvenliği kapatın | |
| 7.27 | Kullanımda olmayan switch'te *Sahte DHCP koruması* (modemin portu seçili) | Bilgisayar yine IP alır | |
| 7.28 | *Ağ haritası* ve *Rapor* | Bağlantılar gerçekle aynı, PDF ve Excel açılır | |
| 7.29 | *Otomatik yedek* > *Şimdi hepsini yedekle*, iki kez | İkincisinde "Değişmemiş" yazar | |
| 7.30 | D-Link Smart (DGS-1210): web arayüzünden SNMP'yi ve Read Write topluluğu açıp ekleyin, *Bağlan* | Model, sürüm, portlar ve VLAN'lar web arayüzüyle aynı | |
| 7.31 | Aynı switch'te VLAN 999 ekleyin, **boş** bir portu bu VLAN'a alın, uygulayın | *Doğrulandı* yazar, web arayüzünde *802.1Q VLAN* ve *PVID* aynı görünür | |
| 7.32 | *Kalıcı kaydet*, sonra switch'i yeniden başlatın | VLAN 999 ve port ayarı yerinde durur | |
| 7.33 | Portu eski VLAN'ına alıp VLAN 999'u silin | Web arayüzünde ilk haline döner | |
| 7.34 | *Hızlı loop kontrolü*: laptop'u **kullanımda olmayan** ve başka ağa bağlı olmayan bir switch'e takın, *Kontrolü başlat* | 5-6 saniyede *Çalışan loop yok* | |
| 7.35 | Aynı switch'in iki boş portunu kısa bir kabloyla birbirine takın (STP kapalıyken) | *Loop var* yazar, üç kalın ses çıkar | |
| 7.36 | O kabloyu çıkarın | 5-10 saniyede yeşile döner, iki tiz ses çıkar | |
| 7.37 | *Gelişmiş ayarlar*: boş bir portta *Uç port ve BPDU koruması* ekleyin, uygulayın, sonra kaldırın | İkisinde de *Doğrulandı* yazar | |
| 7.38 | Test switch'inde *VLAN'a IP adresi ver* ve *DHCP sunucusu*, o VLAN'daki porta laptop takın | Laptop doğru ağdan IP alır | |
| 7.39 | *Portlar* > *Port ayarını kopyala* ile bir portun ayarını boş porta verin | Yalnızca farklı ayarların komutu listelenir | |
| 7.40 | *Toplu işlem* > *VLAN: bütün ağ*, yalnızca **planı** görün, uygulamayın | Yazan portlar gerçekten switch'ler arası portlardır | |
| 7.41 | *IP ve cihaz listesi* | Bildiğiniz bir bilgisayarın IP'si, switch'i ve portu doğrudur, Excel açılır | |
| 7.42 | *Rapor*: logo yükleyip PDF hazırlayın | Logo ilk sayfanın sağ üstünde | |
| 7.43 | *Cihaz ekle* > *Ara*, ağda web arayüzlü bir switch varken | Switch listede çıkar | |
| 7.44 | *Switch değiştir*: yedeği olan bir switch'ten test switch'ine, yalnızca planı görün | Port eşlemesi ve taşınacaklar mantıklı | |
| 7.45 | Menüler arasında hızlıca gezin (*Cihazlar*, *Teşhis*, *Hızlı loop kontrolü*, *Ayarlar*) | Sayfalar beklemeden açılır. Yavaş kalan sayfanın adını not edin | |
| 7.46 | 7.35'teki loop sürerken, switch'te SNMP `public` okuması açıksa *Hangi port?* bölümüne bakın | Kabloyu taktığınız iki port yazar | |
| 7.47 | Aynı loop'ta önce başka bir kabloyu, sonra loop kablosunu çıkarıp port numaralarını *Kablo çekme yardımcısı*'na yazın | İlkinde *Loop sürüyor*, ikincisinde *Loop bu porttaydı* | |
| 7.48 | *Ağ haritası*'nı açın, listenizde olmayan bir switch ağdayken | O switch kesik kutuyla ve *Listenizde olmayan switch'ler* tablosunda görünür | |
| 7.49 | Aynı haritada yerini bildiğiniz bir bilgisayarı bulun | IP'si, switch'i ve portu doğrudur. Yanlış "switch" sayılan yazıcı veya bilgisayar varsa not edin | |
| 7.50 | Birbirine bağlı switch'ler listedeyken *Ağ haritası*'nı açın | Aralarında çizgi vardır ve port numaraları doğrudur (LLDP kapalıysa noktalı çizgi) | |
| 7.51 | Harita açıkken switch'ten bir kabloyu çıkarıp başka porta takın, hiçbir düğmeye basmayın | 5-15 saniyede olay listesinde çıkarıldı/takıldı yazar, cihaz haritada yer değiştirir | |
| 7.52 | Yedek bir switch'te *Temel ayarlar* > *Modemden otomatik alsın (DHCP)* | Program switch'i yeni adresinde bulur. Bulamazsa kapatıp açınca eski adres geri gelir | |
| 7.53 | Aynısını DGS-1210 Smart'ta deneyin | IP değişir ya da "web arayüzünden" uyarısı çıkar. Kaydedip yeniden başlatmak gerekiyorsa not edin | |
| 7.54 | *Modem ve IP düzeni* > *Modemleri ara* | Modemin IP'si ve bloğu doğrudur | |
| 7.55 | İki switch'i seçip modemin ağında sıralayın | Önce tek switch denenir, onaydan sonra diğeri geçer, ikisi de yeni adresiyle listede kalır | |
| 7.56 | *Paket izleme* > *İzlemeyi başlat*, sonra bir siteye girin | Paketler akar, `dns` süzgeci sitenin adını gösterir. Bilgisayar yavaşlarsa not edin | |
| 7.57 | Paketleri kaydedip dosyayı Wireshark ile açın | Dosya hatasız açılır | |
| 7.58 | D-Link Smart switch'i Modem bul sayfasından modemin ağına alın | Yeni adresle bağlanır; olmazsa hatada model bilgisi yazar | | |
| 7.59 | Loop varken Şifresiz loop kontrolünü başlatın, Görev Yöneticisi'ni açın | Sonuç birkaç saniyede çıkar, programın işlemci kullanımı düşük kalır, pencere takılmaz | | |
| 7.60 | Ulaşılamayan switch için Kayıp switch'i bul, Ara, Bu adrese bağlan | Şu anki IP'si yazar, cihaz sayfası o adresle açılır | | |
| 7.61 | Kamera, yazıcı ve bilgisayar takılı portlara tıklayın | Marka, model, tür ve IP birkaç saniyede dolar | | |
| 7.62 | Takılı cihazları ve IP'lerini göster düğmesine basın | Bütün portlar tek listede görünür | | |
| 7.63 | Tek bir kameranın IP'sini değiştirin | Onaydan sonra yeni adreste bulunur, görüntü yeni IP'den açılır | | |

## 8. Paylaşılacak cihaz çıktıları

PuTTY'de oturum kaydını açıp aşağıdakileri çalıştırın. Bir komut reddedilirse hata satırını da bırakın, o da bilgi verir.

| Marka | Komutlar |
|---|---|
| D-Link (klasik: DES-3200, DGS-3120...) | `show switch`, `show ports`, `show ports description`, `show vlan`, `show config current_config`, `show fdb`, `show lldp remote_ports mode detailed`, `show error ports 1-4`, `save` |
| D-Link (DGS-1510, 3130, 3630) | `show version`, `show unit`, `show interfaces status`, `show vlan`, `show running-config`, `show mac-address-table`, `show lldp neighbors interface eth1/0/1`, `show interfaces counters errors`, `copy running-config startup-config` |
| D-Link Smart (komut satırı yok) | Etiketin fotoğrafı (model ve H/W Ver.), web arayüzündeki firmware sürümü, programın hata metni |
| D-Link (DGS-1210/ME, R1, R2) | `show switch`, `show ports`, `show vlan`, `show config current_config`, `show poe ports`, `show errors ports 1-4`, `show loopdetect ports`, `save` veya `save config` |
| BDCOM | `show version`, `show interface brief`, `show vlan`, `show running-config`, `show mac address-table`, `show lldp neighbors detail`, `show interface`, `write` |
| Huawei | `display version`, `display esn`, `display bridge mac-address`, `display interface brief`, `display vlan`, `display current-configuration`, `display mac-address`, `display lldp neighbor`, `save` |
| HP / Aruba (ProCurve, ArubaOS-Switch) | `show version`, `show system`, `show interfaces brief`, `show vlans`, `show running-config`, `show mac-address`, `show lldp info remote-device`, `show interfaces`, `write memory` |
| HP Comware | `display version`, `display device manuinfo`, `display interface brief`, `display current-configuration`, `display mac-address`, `display lldp neighbor-information verbose`, `display interface`, `save` |

**Göndermeden önce temizleyin:** şifre ve `cipher` / `secret` / `password` satırları, SNMP topluluk adları, RADIUS/TACACS anahtarları,
genel IP adresleri, müşteri adları. Silmek yerine aynı uzunlukta `XXXX` yazın. Satır yapısını, boşlukları, `--More--`
satırlarını ve soru metinlerini (`[Y/N]` gibi) **değiştirmeyin**; ayrıştırma bunlara bağlıdır.
