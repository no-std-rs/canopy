//! Vehicle manufacturer / diagnostic family taxonomy.

use core::fmt;

/// All supported vehicle brands / diagnostic ecosystems.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum Brand {
    GenericObd = 0,
    Jlr = 1,
    Toyota = 2,
    Nissan = 3,
    Bmw = 4,
    MercedesBenz = 5,
    Vag = 6,
    Ford = 7,
    Volvo = 8,
    Gm = 9,
    Honda = 10,
    Hyundai = 11,
    Mazda = 12,
    Mitsubishi = 13,
    Opel = 14,
    Porsche = 15,
    Psa = 16,
    Renault = 17,
    Subaru = 18,
    Suzuki = 19,
    Fiat = 20,
    Chrysler = 21,
    Daewoo = 22,
    Holden = 23,
    Isuzu = 24,
    Saab = 25,
    Smart = 26,
    Sprinter = 27,
}

impl Brand {
    /// Complete ordered list of all 28 brand profiles.
    pub const ALL: &'static [Brand] = &[
        Brand::GenericObd,
        Brand::Jlr,
        Brand::Toyota,
        Brand::Nissan,
        Brand::Bmw,
        Brand::MercedesBenz,
        Brand::Vag,
        Brand::Ford,
        Brand::Volvo,
        Brand::Gm,
        Brand::Honda,
        Brand::Hyundai,
        Brand::Mazda,
        Brand::Mitsubishi,
        Brand::Opel,
        Brand::Porsche,
        Brand::Psa,
        Brand::Renault,
        Brand::Subaru,
        Brand::Suzuki,
        Brand::Fiat,
        Brand::Chrysler,
        Brand::Daewoo,
        Brand::Holden,
        Brand::Isuzu,
        Brand::Saab,
        Brand::Smart,
        Brand::Sprinter,
    ];

    /// Short canonical slug used in CLI arguments, capture logs, and DB keys.
    pub const fn slug(self) -> &'static str {
        match self {
            Brand::GenericObd => "obd",
            Brand::Jlr => "jlr",
            Brand::Toyota => "toyota",
            Brand::Nissan => "nissan",
            Brand::Bmw => "bmw",
            Brand::MercedesBenz => "benz",
            Brand::Vag => "vag",
            Brand::Ford => "ford",
            Brand::Volvo => "volvo",
            Brand::Gm => "gm",
            Brand::Honda => "honda",
            Brand::Hyundai => "hyundai",
            Brand::Mazda => "mazda",
            Brand::Mitsubishi => "mitsubishi",
            Brand::Opel => "opel",
            Brand::Porsche => "porsche",
            Brand::Psa => "psa",
            Brand::Renault => "renault",
            Brand::Subaru => "subaru",
            Brand::Suzuki => "suzuki",
            Brand::Fiat => "fiat",
            Brand::Chrysler => "chrysler",
            Brand::Daewoo => "daewoo",
            Brand::Holden => "holden",
            Brand::Isuzu => "isuzu",
            Brand::Saab => "saab",
            Brand::Smart => "smart",
            Brand::Sprinter => "sprinter",
        }
    }

    /// Human-readable brand display name.
    pub const fn display_name(self) -> &'static str {
        match self {
            Brand::GenericObd => "Generic OBD-II",
            Brand::Jlr => "Jaguar Land Rover",
            Brand::Toyota => "Toyota / Lexus",
            Brand::Nissan => "Nissan / Infiniti",
            Brand::Bmw => "BMW / MINI",
            Brand::MercedesBenz => "Mercedes-Benz",
            Brand::Vag => "VAG (VW / Audi / Skoda / SEAT)",
            Brand::Ford => "Ford",
            Brand::Volvo => "Volvo",
            Brand::Gm => "General Motors",
            Brand::Honda => "Honda / Acura",
            Brand::Hyundai => "Hyundai / Kia",
            Brand::Mazda => "Mazda",
            Brand::Mitsubishi => "Mitsubishi",
            Brand::Opel => "Opel / Vauxhall",
            Brand::Porsche => "Porsche",
            Brand::Psa => "PSA (Peugeot / Citroen)",
            Brand::Renault => "Renault / Dacia",
            Brand::Subaru => "Subaru",
            Brand::Suzuki => "Suzuki",
            Brand::Fiat => "Fiat / Alfa Romeo",
            Brand::Chrysler => "Chrysler / Dodge / Jeep",
            Brand::Daewoo => "Daewoo",
            Brand::Holden => "Holden",
            Brand::Isuzu => "Isuzu",
            Brand::Saab => "Saab",
            Brand::Smart => "Smart",
            Brand::Sprinter => "Mercedes-Benz Sprinter",
        }
    }

    /// Case-insensitive ASCII slug lookup without allocation.
    pub fn from_slug(input: &str) -> Option<Self> {
        let s = input.trim();
        for &b in Self::ALL {
            if b.slug().eq_ignore_ascii_case(s) {
                return Some(b);
            }
        }
        // Common aliases
        if s.eq_ignore_ascii_case("landrover")
            || s.eq_ignore_ascii_case("land-rover")
            || s.eq_ignore_ascii_case("lr4")
            || s.eq_ignore_ascii_case("jaguar")
        {
            return Some(Brand::Jlr);
        }
        if s.eq_ignore_ascii_case("mercedes") || s.eq_ignore_ascii_case("mb") {
            return Some(Brand::MercedesBenz);
        }
        if s.eq_ignore_ascii_case("vw")
            || s.eq_ignore_ascii_case("audi")
            || s.eq_ignore_ascii_case("skoda")
            || s.eq_ignore_ascii_case("seat")
        {
            return Some(Brand::Vag);
        }
        if s.eq_ignore_ascii_case("lexus") {
            return Some(Brand::Toyota);
        }
        if s.eq_ignore_ascii_case("infiniti") {
            return Some(Brand::Nissan);
        }
        if s.eq_ignore_ascii_case("mini") {
            return Some(Brand::Bmw);
        }
        if s.eq_ignore_ascii_case("kia") {
            return Some(Brand::Hyundai);
        }
        if s.eq_ignore_ascii_case("peugeot") || s.eq_ignore_ascii_case("citroen") {
            return Some(Brand::Psa);
        }
        if s.eq_ignore_ascii_case("obd2") || s.eq_ignore_ascii_case("obdii") {
            return Some(Brand::GenericObd);
        }
        None
    }
}

impl fmt::Display for Brand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_name())
    }
}
