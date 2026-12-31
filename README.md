# Switch Aracı

Çok markalı ağ switch'lerini tek arayüzden kuran, yöneten ve sahada teşhis eden Windows uygulaması. Sürüm 2.7.0.

- [Programı çalıştırma](#programı-çalıştırma)
- [.exe paketini üretme](#exe-paketini-üretme)
- Kullanım: [ilk kurulum](#ilk-kurulum-ipsiz-veya-fabrika-ayarındaki-switch), [değişiklik yapma](#değişiklik-yapma),
  [teşhis](#teşhis), [Excel / CSV](#excel--csv), [port profilleri](#port-profilleri), [toplu işlem](#toplu-işlem)
- [Marka desteği](#marka-desteği), [komut farklarını ayarlama](#komut-farklarını-ayarlama), [sorun giderme](#sorun-giderme)

## Programı çalıştırma

Gerekenler: 64-bit Windows 10 veya 11. Python gerekmez.

1. `SwitchAraci-2.7.0.zip` dosyasını indirdiyseniz veya e-postayla aldıysanız, **açmadan önce** sağ tıklayın:
   *Özellikler > Engellemeyi Kaldır > Tamam*. Bunu atlarsanız Windows paketteki dosyaları engelleyebilir ve program
   kendi penceresi yerine tarayıcıda açılır.
2. ZIP'in **tamamını** bir klasöre çıkarın. `SwitchAraci.exe` tek başına çalışmaz, yanındaki `_internal` klasörü gerekir.
3. `Simulasyon.bat` ile başlayın: birbirine kablolanmış 12 sahte switch gelir, gerçek ağa dokunulmaz.
4. Gerçek cihazlar için `SwitchAraci.exe`.

Program imzalı olmadığı için ilk açılışta Windows SmartScreen uyarabilir (*Ek bilgi > Yine de çalıştır*).

| Ek bileşen | Ne için | Yoksa |
|---|---|---|
| WebView2 | Uygulama penceresi. Windows 11'de hazırdır | Arayüz tarayıcıda açılır, üstte *Uygulamayı kapat* düğmesi olur |
| [Npcap](https://npcap.com) | *Hattı dinle* ve *Hızlı loop kontrolü* | O adım kapalıdır. Lisansı gereği pakete konmaz |
| Yönetici yetkisi | Yalnızca adres taraması ve DHCP | Gerektiğinde program içinden istenir |
| USB-konsol sürücüsü | Konsol kablosu | COM port listede görünmez |

**Kaldırma:** klasörü silin. Ayarlar ve yedekler `%LOCALAPPDATA%\SwitchAraci` altındadır. Şifreler
*Kimlik Bilgileri Yöneticisi*'nde kalır; silmek için önce cihazları programdan silin.

## .exe paketini üretme

Windows'ta, [Python 3.13 64-bit](https://www.python.org/downloads/) kuruluyken **`paketle.bat`** dosyasına çift tıklayın.
Kendi sanal ortamını kurar, derler, üretilen `.exe`'yi **denetler** ve `dist\SwitchAraci-2.7.0.zip` dosyasını hazırlar.
İlk seferde internet gerekir. PyInstaller başka işletim sisteminden Windows paketi üretemez.

Denetim, paketin içinden gerçekten çalıştırarak şunlara bakar: Paramiko 3.5.1, bütün YAML profilleri, sahte cihazlara SSH ve
Telnet, web sayfaları, Excel, PDF, Windows şifre kasası, Scapy (Npcap bağlantısı ve üretici listesi), COM port, ağ kartları, WebView2 dosyaları.
Bir eksik varsa ZIP üretilmez. Aynı denetimi sorun yaşayan bir bilgisayarda da yapabilirsiniz:

```bat
SwitchAraci.exe --kontrol rapor.txt
```

Sonrasında [WINDOWS-TEST-LISTESI.md](WINDOWS-TEST-LISTESI.md) dosyasını izleyin.

**Lisans uyarısı:** Pakete giren Scapy GPL-2.0, Paramiko LGPL-2.1 lisanslıdır. Kurum içinde kullanmak sorun değildir. Paketi kurum
dışına (müşteriye) **dağıtacaksanız** GPL kaynak kodu paylaşma yükümlülüğü getirir; önce hukuki görüş alın.
Bütün bileşenlerin listesi pakette `LISANSLAR` klasöründedir.

### Kaynak koddan çalıştırma

```bat
py -3.13 -m venv .venv
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python run.py --sim
```

Seçenekler: `--sim` simülasyon, `--browser` pencere yerine tarayıcı, `--data-dir KLASÖR` farklı veri klasörü.

## İlk kurulum (IP'siz veya fabrika ayarındaki switch)

Sol menüde *İlk kurulum*:

| Yöntem | Gerekenler | Ne yapar |
|---|---|---|
| Konsol kablosu | COM port (CH340, FTDI, Prolific sürücüsü) | Her durumda çalışır. Hızı otomatik bulur. |
| Fabrika adreslerini tara | Yönetici yetkisi | 10.90.90.90, 192.168.0.1 gibi adreslere bakar. Karta geçici IP ekler. |
| Hattı dinle | [Npcap](https://npcap.com) | LLDP, CDP, MNDP, ARP ve DHCP isteklerini gösterir. Ayar değiştirmez. |
| DHCP ile IP ver | Yönetici yetkisi | Seçili kartta en çok 15 dakika DHCP açar. |

Eksik olan bileşen yalnızca kendi adımını kapatır. Npcap lisansı gereği uygulamayla dağıtılmaz.

Bağlandıktan sonra ad, kalıcı IP, kullanıcı ve SSH bilgilerini girip önizleyin. **Onayla ve kur** deyince
ayarlar gönderilir, sıfırdan bağlanılarak doğrulanır ve ancak doğrulanırsa kalıcı kaydedilir.

**Yönetim IP'si vermek zorunlu değildir.** *Bu switch nasıl kullanılacak?* sorusunda *IP verme* seçeneğini işaretlerseniz yalnızca
girdiğiniz ayarlar (ad, yönetici hesabı, NTP) yapılır. Konsoldan bağlıysanız sonraki değişiklikler için yine konsol
kablosu gerekir. Ağdan bağlıysanız switch'in şu anki adresine ve adres alma biçimine dokunulmaz.

- Bilgisayarı switch'e **doğrudan** bağlayın. Kart çalışan bir ağa bağlı görünüyorsa veya hatta başka bir DHCP
  sunucusu varsa DHCP başlatılmaz; sonradan sezilirse kendini kapatır.
- Eklenen geçici IP ve güvenlik duvarı izni program kapanırken kaldırılır. Program çökerse sonraki açılışta
  *İlk kurulum* sayfasında kaldırma düğmesi çıkar. Geçici IP'ler bilgisayar yeniden başlayınca da silinir.
- Yönetici penceresini farklı bir Windows hesabıyla açarsanız cihaz listesi aynı kalır, ama şifre kasası o
  hesabındır; kayıtlı şifreleri yeniden girmeniz gerekir.

Simülasyonda deneyecekleriniz: `SIM-COM7` fabrika ayarında Huawei (yeni bir konsol şifresi belirleyin),
`SIM-COM8` fabrika ayarında HP (şifresiz), tarama D-Link'i (şifresiz), DHCP ise BDCOM'u (admin / admin) bulur.
Kalıcı IP olarak `127.0.41.5` gibi bir adres yazın.

## Değişiklik yapma

1. Değişikliği ilgili sekmeden **listeye ekleyin**:
   - *VLAN'lar*: VLAN ekleyin, *Düzenle* ile adını ve portlarını değiştirin, *Sil* ile silin. Silinen VLAN'ın etiketsiz portları VLAN 1'e geçer.
   - *Portlar*: bir veya daha çok port işaretleyip *Seçili portları düzenle* düğmesine basın. Tür (access / trunk), VLAN, açıklama, açma/kapama, PoE ve hız tek formdadır.
   - *Port grubu*: 2-8 portu LACP ile birleştirin, grubun VLAN'ını ayarlayın veya grubu silin.
   - *Kullanıcı ve SNMP*: yönetici ekleyin, şifre değiştirin, kullanıcı silin, SNMP topluluğu ekleyin veya silin.
   - *Temel ayarlar*: cihaz adı, DNS, saat, SSH ve yönetim IP'si.
2. Önce/sonra özetini, uyarıları ve gönderilecek komutları inceleyin.
3. **Yedekle ve uygula**: yapılandırma yedeklenir, komutlar gönderilir, cihaza **sıfırdan yeniden bağlanılır**,
   sonuç okunup fark gösterilir.
4. Her şey yolundaysa **Kalıcı kaydet**. Kaydetmezseniz cihaz yeniden başlayınca eski ayarına döner.

Değişiklikten sonra cihaza yeniden bağlanılamazsa kalıcı kaydetme yapılmaz. Yönetim IP'si değişince
bağlantı yeni adresten denenir; o adreste farklı bir SSH kimliği yanıt verirse şifre gönderilmez.
Yedek alınamazsa veya cihaz önizlemeden sonra değişmişse hiçbir komut gönderilmez.

Yedekler: `%LOCALAPPDATA%\SwitchAraci\yedekler`. Geri yükleme için *Yedekten geri yükleme* bölümüne bakın.

Simülasyonda IP değişikliğini denemek için cihazın kendi ağından bir adres (ör. `127.0.14.50`) yazın.
Başka bir ağ yazarsanız ulaşılamama durumunu, *Sahte cihazı yeniden başlat* ile de geri dönüşü görürsünüz.

## Gelişmiş ayarlar ve port kopyalama

Cihaz sayfasındaki *Gelişmiş ayarlar* sekmesinde her özelliğin ne işe yaradığı, kayıtlı ayarları ve dikkat edilecekler yazar. Modelde olmayanlar en altta listelenir.

| Bölüm | Özellikler |
|---|---|
| Port | Telefon VLAN'ı, port yalıtımı, port aynalama, hız sınırı, trafik önceliği |
| STP | Ana switch önceliği, uç port ve BPDU koruması |
| Yönlendirme | VLAN'a IP adresi, VLAN'lar arası yönlendirme, statik rota, DHCP sunucusu, DHCP yönlendirme |
| Erişim ve kayıt | Ağlar arası erişim kuralı, RADIUS, 802.1X, syslog |

- **Gerçek cihazda denenmedi, yalnızca simülatörde çalıştı.** İlk denemeyi kullanımda olmayan bir switch'te yapın.
- Destek markaya göre değişir. En çok özellik Cisco ve HP ProCurve'dedir. Huawei'de RADIUS ve 802.1X, BDCOM'da erişim kuralı ve 802.1X, D-Link'te erişim kuralı, Cisco'da hız sınırı yoktur. Dell, TP-Link ve Smart modellerde yalnızca telefon VLAN'ı vardır.
- VLAN'lar arası yönlendirme Cisco ve HP ProCurve'de ayrıca açılır. Diğer markalarda VLAN'lara IP verince kendiliğinden çalışır.
- Bazı küçük modeller markanın komutunu desteklemez (örneğin L2 switch'te DHCP sunucusu). Switch komutu reddederse program bunu yazar.
- Telefon VLAN komutu olmayan modellerde VLAN porta etiketli eklenir, telefonda numarayı elle yazmanız gerekebilir.
- **Port kopyalama:** *Portlar* sekmesinde *Port ayarını kopyala*. Bir portun VLAN, PoE, hız, güvenlik ve gelişmiş ayarlarını seçtiğiniz portlara verir.

## Switch değiştirme

Soldaki *Switch değiştir* sayfası, eski switch'in **yedeğindeki** ayarları yeni switch'e taşır. Yeni switch başka marka olabilir, eski switch'in çalışması gerekmez.

1. Yeni switch'i *İlk kurulum* ile hazırlayıp listeye ekleyin.
2. Eski switch'in yedeğini ve yeni switch'i seçin. Hangi portun hangi porta taşınacağı gösterilir, değiştirebilirsiniz.
3. *Yeni switch'in listesine ekle* deyin, komutları inceleyip uygulayın.

Taşınanlar: cihaz adı, VLAN'lar, port ayarları, açıklamalar, koruma ve gelişmiş ayarlar. Yönetim IP'si, kullanıcılar, RADIUS ve port grupları taşınmaz, elle yapılacaklar listesinde yazar.

## Port grubu, kullanıcı, SNMP ve yeniden başlatma

Komutlar yalnızca simülatörde denendi, ilk denemeyi kullanımda olmayan bir switch'te yapın. Dell'de ve Ruijie'de port grubu ve yeniden başlatma yoktur.
TP-Link'te bu dört işlemin hiçbiri yoktur.

- **Port grubu:** karşı cihazda da aynı grup kurulmalıdır. İki taraf hazır olana kadar tek kablo takılı kalsın, yoksa loop oluşabilir.
  Grup silinirken aynı nedenle ilk port dışındakiler kapatılır. Klasik D-Link'te grubun VLAN'ı sonradan değiştirilemez, grup silinip yeniden kurulur.
- **Kullanıcı silme:** programın bağlandığı hesap ve son kalan hesap silinemez. HP ProCurve tek yönetici hesabı kullanır, orada yalnızca değiştirilir.
- **SNMP:** yalnızca okuma yetkisi verilir (v2c). Huawei ve HPE Comware topluluk adını şifreli gösterir, silmek için adı elle yazarsınız.
- **Yeniden başlatma:** cihaz sayfasındaki *Switch'i yeniden başlat* düğmesi. Kaydedilmemiş ayar varsa ayrıca onay ister ve yedeğini alır. Program switch açılana kadar bekler ve sonucu yazar.

## Koruma (STP, loop koruması ve diğerleri)

Cihaz sayfasındaki *Koruma* sekmesi her özelliğin ne işe yaradığını, ne zaman gerektiğini ve şu anki durumunu gösterir.

| Özellik | Kısaca |
|---|---|
| STP | Döngü yapan kabloyu bekletir, ağ çökmez |
| Loop koruması | Kendi test paketini geri alan portta önlem alır |
| Broadcast fırtınası sınırı | Broadcast trafiğini port hızının %10'u ile sınırlar |
| LLDP | Hangi kablonun hangi cihaza gittiğini gösterir |
| IGMP snooping | Kamera / IPTV yayınını yalnızca izleyen porta gönderir |

*Aç* ve *Kapat* düğmeleri değişikliği listeye ekler. Komutları görüp onaylayınca uygulanır, kalıcı kaydetme ayrıca sorulur.
Yalnızca markanın profilinde tanımlı özellikler görünür.

## Port bilgisi ve PoE

Switch görünümünde bir porta (veya Portlar tablosunda satırına) tıklayın. Açılan kartta bağlantı, hız, PoE durumu ve çektiği güç,
VLAN'lar, takılı cihaz ve hata sayıları görünür. BDCOM ve Huawei CE'de PoE okunmaz.

Sayfa açık kaldıkça bilgiler **kendiliğinden tazelenir**: bağlantı, hız ve PoE birkaç saniyede bir, takılı cihaz ve hatalar 20 saniyede bir.
Bunun için switch'te tek bir oturum açık tutulur; sayfadan çıkınca 20 saniye içinde kapanır.

Kartta ayrıca iki kısa iş vardır. İkisi de önce komutları gösterip onay ister, switch'in ayarını değiştirmez:

- **Takılı cihazı yeniden başlat:** porttaki PoE'yi 5, 10 veya 30 saniye kesip yeniden verir (kamera, telefon, access point için).
  Bağlantı koparsa program açma komutunu 90 saniye boyunca yeniden dener, başaramazsa açıkça söyler.
- **Kablo testi:** kopukluğu ve yaklaşık kaç metrede olduğunu gösterir. Portun bağlantısı birkaç saniye kesilebilir. SFP portta çalışmaz.

### Porta takılı cihaz ve IP'si

Bir porta tıklayınca kartta takılı cihazın **markası, modeli, türü, adı, IP ve MAC adresi** görünür. Program bunları cihazın herkese açık tanıtımından okur:
ONVIF (kamera), UPnP, mDNS, NetBIOS (Windows adı), SNMP `public`, web sayfasının başlığı ve LLDP. Şifre denenmez. Cihaz kendini tanıtmıyorsa tür, ağ kartının
üreticisinden ve açık portlardan çıkarılır ve yanında **Tahmin** yazar. IP'nin bulunması için bilgisayarın cihazla aynı ağda olması gerekir.

*Portlar* sekmesindeki **Takılı cihazları ve IP'lerini göster** düğmesi bütün portları tek listede toplar.

**IP değiştirme:** kamera ve kayıt cihazlarında **IP'sini değiştir** düğmesi çıkar. Cihazın kendi kullanıcı adı ve şifresi gerekir; şifre saklanmaz. Program önce ayarı okur, eski
ve yeni değeri gösterir, onaylayınca yazar ve cihazı yeni adreste MAC adresinden arar. Hikvision (ISAPI), Dahua (CGI) ve ONVIF destekleyen diğer markalar kullanılabilir. Yanlış şifre tek kez denenir.
Gerçek kamerada henüz denenmedi, önce tek kamerada deneyin. Yazıcı, bilgisayar ve diğer cihazlarda program IP yazamaz: web arayüzünü açar ya da modemde MAC adresine IP ayırmanızı söyler.

## Trafik, port güvenliği ve sahte DHCP koruması

- **Trafik:** cihaz sayfasındaki *Trafik* sekmesi, sekme açıkken port başına gelen ve giden hızı çizer. SNMP topluluk adı kayıtlıysa sayaçlar oradan okunur.
- **Port güvenliği:** *Seçili portları düzenle* formunda. Porta en çok kaç cihaz bağlanabileceğini belirler, ilk görülenler öğrenilir. Trunk ve grup portlarında açılmaz.
- **Sahte DHCP koruması:** *Koruma* sekmesinin altında. Yalnızca seçtiğiniz portlardan IP dağıtılabilir.
  **Modem veya DHCP sunucusunun portunu seçmezseniz kimse IP alamaz.** İlk denemeyi iş saatleri dışında yapın.

| Marka | Port güvenliği | Sahte DHCP koruması | Kablo testi |
|---|---|---|---|
| D-Link (klasik ve DGS-1510 ailesi), Cisco IOS, Huawei S serisi, HPE Comware, HP ProCurve / ArubaOS-Switch | Var | Var | Var |
| Aruba AOS-CX | Yok | Var | Var |
| BDCOM | Yok | Var | Yok |
| Juniper | Var | Yok | Var |
| Diğerleri | Yok | Yok | Yok |

Bu komutlar yalnızca simülatörde denendi. Aynı markanın bazı modelleri kablo testini desteklemez, program bunu söyler.

## Modem bulma ve switch'leri aynı IP bloğunda sıralama

*Modem ve IP düzeni* sayfasında **Modemleri ara** düğmesi ağa takılı modemleri bulur: bilgisayarın ağ geçidi, IP dağıtan (DHCP) cihazlar, UPnP duyuruları ve Npcap kuruluysa yaygın modem adresleri denenir.
Modem başka bir IP bloğunda olsa da bulunur. Başka VLAN'daki modem görünmez.

1. Modemin satırında **Switch'leri bu ağda sırala** düğmesine basın.
2. Bilgisayar o ağda değilse program, onayınızla ağ kartına **geçici** bir adres ekler. Mevcut adresiniz silinmez, geçici olan aynı sayfadan veya program kapanınca kaldırılır. Yönetici yetkisi gerekir.
3. Kayıtlı switch'lere sırayla boş adresler önerilir. Dolu adresler atlanır, tablodan düzeltebilirsiniz. Başlangıç adresini modemin DHCP aralığının dışında seçin.
4. **Komutları hazırla** ile önizleyin. Önce tek switch'te denenir, onayınızdan sonra kalanlara geçilir, ilk sorunda durur. Yeni adresten bağlanılamayan switch'te değişiklik kaydedilmez.

İsterseniz hepsini DHCP'ye de çevirebilirsiniz. Tek switch için: cihaz sayfası > *Temel ayarlar* > *Yönetim IP adresi* > *Modemden otomatik alsın (DHCP)*. Program switch'i yeni adresinde MAC'inden bulur.
D-Link DGS-1210, DES-1210 ve DGS-1500 Smart modellerde IP ayarı SNMP ile yapılır. Adresin yeri modelde doğrulanamazsa hiçbir şey yazılmaz ve web arayüzüne yönlendirilirsiniz. Hata mesajındaki model bilgisini gönderirseniz o sürüm eklenebilir. Bazı sürümler yeni adrese ancak kaydedip yeniden başlatınca geçer; program bunu söyler. DGS-1100'de IP yalnızca web arayüzünden değişir.

### Switch'e ne eski ne yeni IP ile ulaşılamıyorsa

1. Bilgisayarı ağ kablosuyla o switch'e takın. *Cihazlar* sayfasında **Kayıp switch'i bul** düğmesine, sonra **Ara**'ya basın (Npcap gerekir).
2. Program switch'i MAC adresinden tanır ve şu anki IP'sini yazar. **Bu adrese bağlan** düğmesi gerekirse bilgisayara geçici adres ekler ve switch'i açar.
3. Bulunamazsa switch'in elektriğini kesip 10 saniye sonra verin, 2 dakika bekleyip yeniden arayın. Kaydedilmemiş IP değişikliği böyle silinir.

En sık neden bilgisayardır: programın eklediği geçici adres, program kapanırken silinir. Switch'ler modemin ağına geçtiyse bilgisayarın da aynı modemden IP alması gerekir.
Adresini DHCP'den alan D-Link Smart switch'lerde sabit adres önce yazılıp geri okunur, DHCP ancak ondan sonra kapatılır. Switch bunu kabul etmezse ayara dokunulmaz.

## Paket izleme

*Paket izleme* sayfası, bilgisayarın ağ kartına gelen paketleri canlı gösterir (Npcap gerekir): protokoller, en çok trafik üretenler, kimin kiminle konuştuğu ve paketlerin içeriği.

- Süzgece IP, MAC, port numarası veya protokol yazın: `dns 10.10.0.50`, `443`, `vlan 20`. `!arp` yazarsanız ARP paketleri gizlenir.
- IP çakışması, birden çok DHCP sunucusu ve yayın fırtınası kendiliğinden uyarı olarak çıkar.
- **Wireshark dosyası olarak kaydet** süzgece uyan paketleri `.pcap` olarak verir. Bellekte son 20.000 paket tutulur.
- Switch, başka cihazların paketlerini bilgisayarınıza göndermez. Onları görmek için o portu bilgisayarınızın portuna aynalayın (*Gelişmiş ayarlar* > *Port aynalama*).
- *Switch portlarının trafiği* bölümü bütün kayıtlı switch'lerin en yoğun portlarını sıralar. Bunun için Npcap gerekmez.

## Ağ haritası, cihaz listesi ve rapor

- **Ağ haritası:** ağı tarar, kayıtlı switch'leri okur ve kimin kime hangi porttan bağlı olduğunu çizer.
  - Sayfa açıkken canlıdır: kayıtlı bir switch'te kablo takıp çıkardığınızda birkaç saniyede yenilenir ve hangi portta ne olduğu listelenir.
  - LLDP kapalıysa bağlantı switch'lerin MAC tablolarından çıkarılır ve noktalı çizilir. Bunun için iki switch'ten en az birinin MAC tablosu okunabilmelidir.
  - Listenizde olmayan switch'ler kesik kutuyla görünür, tıklayınca eklenir. SNMP `public` okumasına açıklarsa bağlantıları ve arkalarındaki cihazlar da şifresiz okunur.
  - Bilgisayar, kamera, yazıcı gibi cihazlar takılı oldukları switch'in yanında port, ad ve IP ile listelenir. Port bilgisi, kayıtlı ya da SNMP'si açık bir switch'in MAC tablosundan gelir. Böyle bir switch yoksa cihazlar "Yeri bilinmeyen" kutusunda çıkar.
  - Tek portun arkasında üç veya daha çok cihaz varsa oraya "Switch veya AP olabilir" kutusu konur. Yönetilmeyen küçük switch'ler böyle fark edilir.
  - Yalnızca taranan ağdaki cihazlar IP ile görünür; başka VLAN'dakiler MAC adresiyle çıkabilir. Birden fazla ağı virgülle ayırarak yazın. Tarama şifre denemez, ayar değiştirmez.
- **IP ve cihaz listesi:** ağdaki cihazların IP, MAC, üretici, switch, port ve VLAN bilgisini çıkarır, Excel'e aktarır. IP adresi yalnızca cihaz bilgisayarınızla aynı ağdaysa veya switch o VLAN'ın ağ geçidiyse görünür.
- **Rapor:** seçtiğiniz switch'ler için PDF ve Excel hazırlar. Aynı sayfadan firma logonuzu yükleyebilirsiniz. Şifre, SNMP topluluk adı ve ham ayar rapora girmez.
- **Müşteri / şube:** cihazı düzenlerken yazarsanız cihaz listesi ve seçim kutuları buna göre gruplanır.

## İzleme, Windows bildirimleri ve otomatik yedek

**İkisi de kapalı gelir ve yalnızca program açıkken çalışır.**

- **Bildirimler:** *Ayarlar* sayfasından açılır. Switch'e ulaşılamaması, izlenen portun düşmesi, loop ve ayar değişikliği bildirilir, hepsi *Uyarılar* sayfasında da listelenir.
  Trunk portlar kendiliğinden izlenir, başka portu port kartındaki *Bu portu izle* ile ekleyin. *Deneme bildirimi gönder* ile Windows'ta göründüğünü kontrol edin.
- **Otomatik yedek:** *Otomatik yedek* sayfasından günlük veya haftalık açılır. Kaçan yedek program açılınca alınır. Ayarı değişmemiş switch için yeni dosya yazılmaz; değişen için *Ne değişmiş?* düğmesi farkı gösterir.
- Konsolla eklenen switch'ler izlenmez ve otomatik yedeklenmez. Şifresi reddedilen switch'e, siz yeniden bağlanana kadar oturum açılmaz.

## Yedekten geri yükleme

*Yedekler* sekmesinde yedeğin yanındaki *Geri yükle* düğmesine basın. Yedek şu anki ayarla karşılaştırılır, yalnızca fark gönderilir; switch yeniden başlamaz.
Önce şimdiki ayarın yedeği alınır, sonunda kalıcı kaydetme ayrıca sorulur.

- **Geri gelenler:** switch adı, VLAN'lar, portların VLAN'ı, açıklaması ve açık/kapalı durumu, STP gibi korumalar, diğer ayar satırları.
- **Gönderilmeyip listelenenler:** şifre, kullanıcı, SNMP ve sertifika satırları, port grupları. Ağdan bağlıyken yönetim IP'si de değiştirilmez.
- Yedekte olmayan fazladan ayar satırları silinmez, listelenir. Fazla VLAN'lar silinir.
- Cisco VLAN adlarını yapılandırmaya yazmaz, bu yüzden adlar geri gelmez.
- Bilgisayardaki bir yedek dosyası *Listeye ekle* ile kullanılabilir. Başka marka veya modelin dosyası reddedilir.

## Firmware güncelleme

Uygulama internete bağlanmaz. Dosyayı üreticinin sitesinden siz indirirsiniz.

1. **Firmware** sayfasında dosyayı, uyduğu modelleri ve sürümünü ekleyin. Üreticinin yazdığı MD5 veya SHA-256 özetini de girin.
2. Switch'in sayfasındaki **Firmware** sekmesinde *Güncelleme mevcut* yazısını görünce *İncele* deyin. Gönderilecek komutlar gösterilir.
3. *Yedekle ve dosyayı yükle*: yapılandırma yedeği alınır, dosya gönderilir ve switch'te denetlenir. Switch eski sürümle çalışmayı sürdürür.
4. Ayrı onayla *Yeni sürümle yeniden başlat*. Bu sırada bağlı cihazların ağı kesilir.

| Marka | Durum |
|---|---|
| HP / Aruba, Aruba CX, D-Link | Yeni sürüm diğer alana yazılır, eskisi switch'te kalır |
| Huawei, HP Comware, Cisco IOS, D-Link (DGS-1510, 3130, 3630) | Yeni dosya eskisinin yanına konur |
| BDCOM | Yok: çalışan yazılımın üzerine yazar, yarıda kesilirse switch açılmayabilir |
| Juniper | Yok: TFTP desteklemez |
| Dell OS6 | Şimdilik yok: akış hiç denenemedi |
| Ruijie | Yok: yüklenen sürümü ayrı onay beklemeden etkinleştirir |
| Diğerleri | Yok: güvenli yöntem tanımlı değil |

- Komutlar üretici yazımına göre hazırlandı ve yalnızca simülatörde denendi. **İlk denemeyi kullanımda olmayan bir switch'te, konsol kablosu takılıyken yapın.**
- Gerçek kullanımda program yönetici olarak açılmalıdır: Windows güvenlik duvarında yalnızca o switch için geçici izin açılır, iş bitince silinir.
- Switch'e ağdan bağlı olmalısınız; konsol kablosundan dosya gönderilmez.
- Aynı anda tek switch güncellenir. Eski sürüme dönüş ve yığın (stack) güncellemesi yoktur.

## Ağdaki switch'leri bulup ekleme

*Cihaz ekle* sayfasında *Ara* düğmesine basın. Bilgisayarın ağında SSH, Telnet, SNMP veya web arayüzü açık cihazlar listelenir; istediklerinizi işaretleyip tek kullanıcı adı ve şifreyle ekleyin.
Web arayüzlü D-Link Smart modeller için yazma yetkili topluluk adı sorulur. Tarama şifrenizi göndermez, SNMP'de yalnızca `public` adıyla okuma dener. Marka tahminidir, yanlışsa listeden düzeltin. IP'si olmayan switch burada çıkmaz, *İlk kurulum* sayfasını kullanın.

## Aptal mod ve fabrika ayarı

İkisi de cihaz sayfasında *Aptal mod ve sıfırlama* sekmesindedir. Aptal mod, kurulum sihirbazında *Düz switch yap* seçeneğiyle de açılır.

| | Aptal mod | Fabrika ayarı |
|---|---|---|
| Ne yapar | VLAN'ları siler, bütün portları VLAN 1'e alır | Bütün ayarları siler |
| Cihaz adı, kullanıcılar | Kalır | Silinir |
| Yönetim IP'si | Kalır; isterseniz DHCP'ye bırakılır veya silinir | Silinir |
| Yeniden başlatma | Yok | Var, ağ birkaç dakika kesilir |
| Geri dönüş | Kaydetmediyseniz switch'i kapatıp açın | Yalnızca yeniden kurulum |

**Aptal mod** şu sırayla çalışır: önizleme, onayınız, yedek, uygulama, yeniden bağlanıp doğrulama. Kalıcı kaydetme ayrıca sorulur.

- STP ve loop koruması ayarlarına dokunulmaz.
- Port grubu (LACP / Eth-Trunk) varsa işlem başlamaz, çünkü grubu bozmak loop oluşturabilir.
- Birden çok VLAN'da IP'si olan (yönlendirme yapan) switch'te işlem başlamaz.
- Programın tanıdığı ACL, port güvenliği ve port yalıtımı satırları kaldırılır. Tanımadıkları silinmez, *Elle bakmanız gereken satırlar* altında gösterilir.
- Yönetim IP'si VLAN 1 dışındaysa taşıma işi konsol kablosu ister.
- *Sabit IP'yi kaldır, DHCP'den alsın* seçeneği **konsol kablosu istemez**. Bağlantı kopar, program switch'i MAC adresinden yeni adresinde bulur, doğrular ve kalıcı kaydetmeyi sorar. Bulamazsa yeni adresi siz yazabilirsiniz; kaydedilmediği için switch'i kapatıp açınca eski IP'si geri gelir.
- *IP'yi tamamen sil* yalnızca konsoldan yapılır: ağdan yapılırsa switch'e bir daha ulaşılamaz. Klasik D-Link'te bu komut yoktur.

**Fabrika ayarı** için cihaz adını yazarak onay verirsiniz. Yedek alınamazsa komut gönderilmez. HP ProCurve/Aruba, HPE Comware, Huawei, D-Link ve Cisco'da çalışır. BDCOM, AOS-CX ve Juniper'de cihazın kendi düğme yöntemini kullanın.

## Teşhis

### Şifresiz loop kontrolü (arıza ziyareti)

Switch'in şifresini bilmediğiniz yerde soldaki **Hızlı loop kontrolü** sayfasını kullanın. Switch eklenmez, switch'e girilmez, ayarı değiştirilmez.

1. Laptop'u **ağ kablosuyla** switch'in boş bir portuna takın (Wi-Fi olmaz) ve *Kontrolü başlat*'a basın.
2. Program saniyede bir küçük deneme paketi gönderir. Switch bu paketi geldiği porta geri vermez; geri dönüyorsa ağda loop vardır.
3. *Loop var* yazınca program portu bulmaya çalışır ve "Loop büyük ihtimalle bu portlarda: 3 15" yazar. Önce o portların kablosunu çıkarın.
4. Port yazmıyorsa kabloları teker teker çıkarın, her birinin port numarasını **Kablo çekme yardımcısı**'na yazın. Program 5-8 saniyede sonucu yazar; loop biten portu gösterir ve kayda geçirir.

Loop sırasında bilgisayar kilitlenmesin diye program gelen paketlerin yalnızca küçük bir kısmını okur ve ağır loop'ta adres taraması yapmaz. Bu durumda portlar, switch listenizde kayıtlıysa ya da kendini duyuruyorsa bulunur. Çok ağır fırtınada Windows'un kendisi yavaşlayabilir; sonuç çıkınca laptop'un kablosunu çıkarabilirsiniz. Sayfayı kapatırsanız kontrol 90 saniye sonra durur.

Port numarası, switch'in port sayaçları SNMP v2c `public` adıyla **okunarak** bulunur; hiçbir şey yazılmaz. Şu durumlarda bulunamaz ve nedeni ekranda yazar:
SNMP kapalıysa, topluluk adı `public` değilse, yönetim IP'si laptop'un ulaşamadığı bir VLAN'daysa, laptop IP almadıysa ya da loop switch'i yanıt veremez hale getirdiyse.
Loop masadaki küçük bir switch'teyse yalnızca o cihaza giden port görünür ve ekranda "bu portun arkasındaki cihazda" yazar.

| Sonuç | Anlamı |
|---|---|
| Loop var | Paket defalarca geri döndü ya da ağdaki bir paket saniyede 100'den çok tekrar ediyor |
| Loop olabilir | Tek yansıma, tekrar eden paketler veya saniyede 1000'den çok broadcast |
| Çalışan loop yok | Paketler dönmedi. Switch loop'u kendisi engellediyse (STP) sonuç yine temiz çıkar |

Switch kendini duyuruyorsa adı, modeli, IP'si ve laptop'un takılı olduğu port da yazılır. **Npcap gerekir**, sahaya gitmeden kurun.
Npcap yoksa yalnızca ağır loop fark edilir ve program "loop yok" demez. Yalnızca laptop'un bulunduğu VLAN görülür. Kontrol 15 dakikada kendiliğinden durur.

### Loop kontrolü

Cihaz sayfasındaki **Loop kontrolü** düğmesi (veya *Teşhis* sayfası) genelde 5-15 saniye boyunca switch'i izler, ayar değiştirmez.
Şüpheli portlar ön panelde **kırmızı** yanar ve hangi işaretten anlaşıldığı yazılır:

| Sonuç | Ne zaman |
|---|---|
| Loop tespit edildi | Switch LLDP'de kendini kendi portunda görüyorsa, STP kablonun aynı switch'e döndüğünü bildiriyorsa, markanın loop koruması port yakaladıysa ya da MAC taşınması ile broadcast artışı aynı porttaysa |
| Loop olabilir | Bu işaretlerden yalnızca biri varsa (MAC taşınması, broadcast artışı, STP'siz çift bağlantı) |
| Kayıtlarda iz var | Şu an belirti yok ama cihaz kayıtlarında loop/storm geçiyor (sarı) |
| Loop belirtisi yok | Hiçbiri yok. Okunamayan işaretler ayrıca yazılır |

Hiç trafik yokken ve LLDP kapalıyken bir loop görünmeyebilir. Komutlar simülatörde sınandı, gerçek cihaz çıktılarıyla doğrulanmadı.
Port kapatma her zaman önizleme ve onay ister.

*Kayıtlardaki loop izlerini sil* düğmesi switch'in kayıtlarını (log) **yeniden başlatmadan** temizler. Kayıtların tamamı silinir, önce bir kopyası
`switch-kayitlari` klasörüne yazılır. Switch silme komutunu kabul etmezse eski satırlar yalnızca programda gizlenir.

### SFP yuvaları

Bazı modellerde (ör. HP 2910al-24G: 21-24) aynı portun hem RJ45 (T) hem SFP (S) girişi vardır. Panelde ikisi de çizilir ama
switch bunu tek port sayar ve ikisinden yalnızca biri çalışır. Yeni model eklemek için profildeki `combo` listesine yazın.

- **Bu MAC hangi portta?** (*Teşhis* sayfası) Kayıtlı tüm switch'lerin MAC tablosuna bakar. Son 4 hane yeterlidir.
  Uplink üzerinden görenleri ayırır, cihazın takılı olduğu portu öne çıkarır.
- **Komşular ve port hataları:** cihaz sayfası > *Teşhis* sekmesi. Komutla okunamayan bölümler, cihaz bilgilerine
  SNMP topluluk adı girdiyseniz SNMP v2c ile tamamlanır.
- **SNMP ile switch bul:** adres aralığını tarar, marka tahmini yapar. SNMP v3 desteklenmez. SNMP ile ayar yalnızca web arayüzlü D-Link Smart modellerde yazılır, diğer markalarda yalnızca okunur.

## Excel / CSV

- *Cihazlar* sayfasındaki **Envanter** düğmeleri marka, model, seri no, yazılım sürümü, IP ve MAC'i indirir.
  Bir kez bağlanılmamış cihazların bu alanları boştur.
- Port listesini cihazın *Portlar* sekmesinden indirip düzenleyin, *Toplu işlem > CSV / Excel dosyasından* ile yükleyin.
  Boş hücreye dokunulmaz, açıklamada `-` siler. Tek satır hatalıysa hiçbir satır alınmaz.

## Port profilleri

Cihaz sayfası > *Port profili*: portları tıklayın (aralık için Shift), profili seçin, VLAN'ı girin. Değişiklikler normal
önizleme listesine eklenir. Hazır profiller (IP Kamera, Access Point, Kullanıcı PC, Kapalı / Boş Port)
*Markalar > Port profilleri* sayfasından düzenlenir.

## Toplu işlem

1. Ortak ayar, dosya veya komut şablonu seçin. Cihazlar yalnızca **okunur** ve cihaz başına komutlar gösterilir.
2. **Tek bir deneme cihazına** uygulanır, yeniden bağlanılıp doğrulanır. Burada durur ve onayınızı bekler.
3. Onaylarsanız o cihaz kalıcı kaydedilir, kalanlar **sırayla** uygulanır, doğrulanır ve kaydedilir.
4. İlk sorunda durur, kalan cihazlara dokunulmaz. Sorunlu cihazda uygulanmış komutlar geri alınmaz ama kaydedilmez.

Kaydedilmemiş değişikliği veya bekleyen listesi olan cihazlar, konsol bağlantıları ve salt okunur markalar alınmaz.
Yönetim IP'leri buradan değil, *Modem ve IP düzeni* sayfasından toplu değiştirilir. Şablonlarda kaydetme, silme, yeniden başlatma ve IP komutları reddedilir;
şablon sonucu otomatik doğrulanamaz, farkı kendiniz kontrol edin.

### Bütün ağa VLAN ekleme

*Toplu işlem > VLAN: bütün ağ*: VLAN'ı bir kez yazıp switch'leri seçin. Program aradaki hatları LLDP/CDP ile bulur, yol üzerindeki kayıtlı switch'leri de ekler ve VLAN'ı o portlarda etiketli geçirir.
Portları düzeltebilirsiniz. Listenizde olmayan bir switch arada kalıyorsa VLAN'ı oraya elle ekleyin. Uygulama yine önce tek switch'te denenir. Aynı yerden VLAN kaldırılabilir.

## Marka desteği

| Destek | Markalar |
|---|---|
| Okuma ve ayar, simülatörde test edildi | D-Link, Huawei, HP / Aruba, BDCOM, Cisco IOS, Juniper EX (yönetim IP'si ve port hızı hariç) |
| Okuma ve ayar, **taslak: hiç test edilmedi** | Ruijie, Dell OS6, TP-Link JetStream |
| Salt okunur | MikroTik, Extreme EXOS, Ubiquiti EdgeSwitch, Zyxel, genel profil |

### D-Link modelleri

Etiketteki model adına (*Model*) ve donanım sürümüne (*H/W Ver.*) bakıp listeden seçin.

| Etikette yazan | Seçilecek | Nasıl yönetilir |
|---|---|---|
| DGS-1210 (H/W A, B, C, D, E, F) | DGS-1210 Smart | SNMP |
| DES-1210 | DES-1210 Smart | SNMP |
| DGS-1500 | DGS-1500 Smart | SNMP. Port açıklaması ve PoE ayarı yoktur |
| DGS-1100 (V2, MP, MPP, ME) | DGS-1100 Smart | SNMP. Port hızı, port grubu, DHCP koruması ve kablo testi yoktur |
| DGS-1210/ME, DES-1210/ME, DGS-1100-06/ME | DGS-1210/ME, DES-1210/ME | SSH, Telnet |
| DGS-1210 (H/W R1, R2) | DGS-1210 R1 / R2 | SSH, Telnet |
| DGS-1250, DXS-1210, DGS-1510, DGS-1520, DGS-3130, DGS-3630 | Kendi adı | SSH, Telnet |
| DES-3000/3028/3200/3528, DGS-3000, DGS-3120/3420/3620 | Kendi adı | SSH, Telnet |

**Smart modelleri eklemek (komut satırı yoktur):**

1. Switch'in web arayüzüne girin (fabrika adresi `10.90.90.90`, şifre `admin`).
2. SNMP'yi açın (menü adı sürüme göre değişir: *System > SNMP Settings* ya da *SNMP > SNMP Global Settings*).
3. Community tablosuna **Read Write** yetkili, kolay tahmin edilmeyen bir ad ekleyin. Web arayüzünden kaydedin (*Save*).
4. Programda *Cihaz ekle*: modeli seçin, bağlantı türü SNMP olur. Topluluk adını yazın.

- Yönetim IP'si, kullanıcılar, SNMP ayarı, firmware ve fabrika ayarı bu modellerde web arayüzünden yapılır.
- SNMP v2c şifresizdir: topluluk adını ağı dinleyen biri görebilir. Yönetim için ayrı VLAN önerilir.
- Alınan yedek, programın okuduğu ayarların dökümüdür. Web arayüzünün yedek dosyası değildir, ikisini de saklayın.
- DES-1210-28 (5.x yazılım) ve DES-1210-10'un düzeni farklıdır, desteklenmez.
- D-Link'in yayımladığı MIB dosyaları ve komut kılavuzlarına göre yazıldı, **gerçek D-Link'te denenmedi**. İlk denemeyi boş bir portta yapın.

Juniper'da değişiklik `commit confirmed` ile denenir: 10 dakika içinde kalıcı kaydetmezseniz cihaz kendisi geri alır.

## Bilmeniz gerekenler

- Şifreler Windows Credential Manager'da saklanır, dosyaya veya kayda yazılmaz.
- Veriler `%LOCALAPPDATA%\SwitchAraci` altındadır. Simülasyon verisi ayrıdır ve kapanışta silinir.
- Okuma sırasında oturumun sayfalaması kapatılır. Klasik D-Link'te bu ayar (`disable clipaging`)
  cihaz genelindedir; oturum kapanırken yeniden açılır.
- `paramiko` 3.5.1'de sabittir. Yükseltmeyin: yeni sürümler eski switch'lerin SSH algoritmalarını kaldırdı.
- Profiller simülatörde veya yalnızca örnek çıktılarla test edildi. Gerçek cihazda ilk denemeyi kritik olmayan bir switch'te yapın.

## Komut farklarını ayarlama

**Tek cihaz için:** cihaz sayfası > *Komut lehçesi*. Seçim sırası: elle seçim, cihazın kendi
yapılandırması, model/sürüm kuralı, marka varsayılanı.

**Kalıcı kural için:** `%LOCALAPPDATA%\SwitchAraci\profiles` klasörüne bir `.yaml` dosyası koyun.
Yerleşik profille aynı `id` kullanılırsa yalnızca yazdığınız satırlar değişir:

```yaml
id: bdcom
presets:                      # liste olduğu için yerleşik listenin yerine geçer
  - label: S3900 yeni sürüm
    model: '^S39'
    version: '^2\.2\.0F'
    options: { access_vlan_cmd: access_vlan, trunk_cmd: cisco, save_cmd: write_all }
```

**Yeni marka için:** farklı bir `id` ile tam profil yazın veya `extends: bdcom` ile benzer birinden türetin.
Örnekler: `app/drivers/profiles/`.

| Marka | Ayarlanabilen farklar |
|---|---|
| D-Link (klasik) | `save` / `save all` / `save config`, VLAN adı / numarası, PVID komutu, `show config` türü |
| BDCOM | `switchport pvid` / `switchport access vlan`, trunk biçimi, ağ geçidi ve PoE komutu, `write` / `write all` / `write memory` / `copy` |
| Huawei | VLAN adı ve kullanıcı şifresi komutu, SSH kaynak arayüzü, `save` / `save all`, CloudEngine için `commit` |
| HP Comware | Comware 5 / 7 kullanıcı komutları, `save` / `save force` |

## Sorun giderme

| Belirti | Yapılacak |
|---|---|
| Program hiç açılmıyor | `SwitchAraci.exe --kontrol rapor.txt` çalıştırıp raporu okuyun. Antivirüs karantinasına bakın |
| Pencere yerine tarayıcı açılıyor | ZIP'in engellemesini kaldırıp yeniden çıkarın. Sürüyorsa [WebView2](https://developer.microsoft.com/microsoft-edge/webview2/) kurun |
| "Komut istemi tanınamadı" | Marka / model ailesi yanlış seçilmiş olabilir. Cihazı düzenleyin |
| Komut reddedildi | Cihaz sayfası > *Komut lehçesi* |
| Port sayısı veya VLAN eksik | Cihaz çıktısı profille uyuşmuyor. *Yapılandırma* sekmesini ve kayıt dosyasını saklayın |
| Geçici IP kalmış | Programı yeniden açın, *İlk kurulum* sayfasındaki kaldırma düğmesine basın. Bilgisayarı yeniden başlatmak da siler |

Kayıt dosyası: `%LOCALAPPDATA%\SwitchAraci\logs\uygulama.log`

## Klasörler

```text
run.py              giriş noktası
paketle.bat         .exe paketini üretir
app/core            modeller, niyetler, hatalar, şifre kasası, kayıt
app/transport       SSH/Telnet oturumu, soru-cevap ve sayfalama döngüsü
app/drivers         sürücüler ve profiles/*.yaml
app/simulator       127.0.0.1 üzerinde sahte switch'ler
app/platform_win    ağ kartı, COM port, geçici IP, yetki denetimi
app/discovery       hat dinleme, fabrika adresleri, marka tahmini
app/provisioning    mini DHCP ve kurulum akışı
app/services        iş mantığı
app/web             arayüz
tests               otomatik testler
paketleme           PyInstaller tarifi, derleme ve denetim betiği
```

## Testler

```bat
.venv\Scripts\pip install -r requirements-dev.txt
.venv\Scripts\python -m pytest
```
