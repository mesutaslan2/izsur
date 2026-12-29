"""Tespit eşikleri. TOML dosyasıyla değiştirilebilir."""

from __future__ import annotations

import ipaddress
import tomllib
from dataclasses import dataclass, fields
from pathlib import Path


@dataclass(frozen=True)
class Config:
    ssh_esik: int = 5  # pencere içinde bu kadar hatalı giriş saldırı sayılır
    ssh_pencere_sn: int = 300
    sprey_kullanici: int = 5  # bu kadar farklı kullanıcı adı denenirse sprey olabilir
    sprey_deneme_orani: float = 3.0  # kullanıcı başına en fazla ortalama deneme
    ele_gecirme_sn: int = 3600  # saldırıdan sonra başarılı girişin izlendiği süre
    tarama_esik: int = 20  # pencere içinde 403/404 dönen farklı yol sayısı
    tarama_pencere_sn: int = 60
    guvenilir_aglar: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for item in fields(self):
            value = getattr(self, item.name)
            if item.name == "guvenilir_aglar":
                if not isinstance(value, tuple) or not all(isinstance(v, str) for v in value):
                    raise ValueError("guvenilir_aglar bir metin listesi olmalı")
                for network in value:
                    ipaddress.ip_network(network)
            elif isinstance(value, bool) or not isinstance(value, int | float) or value <= 0:
                raise ValueError(f"{item.name} pozitif bir sayı olmalı")

    @classmethod
    def from_file(cls, path: Path) -> Config:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        unknown = data.keys() - {item.name for item in fields(cls)}
        if unknown:
            raise ValueError(f"bilinmeyen ayar: {', '.join(sorted(unknown))}")
        if isinstance(data.get("guvenilir_aglar"), list):
            data["guvenilir_aglar"] = tuple(data["guvenilir_aglar"])
        return cls(**data)

    def is_trusted(self, ip: str | None) -> bool:
        if not ip or not self.guvenilir_aglar:
            return False
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:  # log IP yerine alan adı içerebilir
            return False
        return any(address in ipaddress.ip_network(net) for net in self.guvenilir_aglar)
