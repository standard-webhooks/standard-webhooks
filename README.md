dragon-city-nft
dragon-city-nft

Where Empires Are Forged in Crystal Fire

Beneath a burning sunset, an ancient dragon awakens above a city built between waterfalls, floating islands, and sapphire towers. Its blue crystal fire does not destroy — it awakens.

Dragon City is a limited collection of 1,000 fantasy NFTs on TON Testnet, where every dragon guards a district of the crystal empire — from the Ember Hatchlings of the river streets to the Crystal Fire Kings of the floating throne.

Enter the city. Claim your dragon. Rule the crystal sky.

Short version (for marketplaces):

1,000 dragons. One crystal city. Forged in blue crystal fire on TON. Claim your dragon and rule the crystal sky.

One-line version:

Where empires are forged in crystal fire.

Collection Details
Field	Value
Name	Dragon City
Total Supply	1,000
Mint Price	0.1 TON
Royalty	5%
Network	TON Testnet
Creator	Holuwadamilare-gif
Telegram	@tinabil20
Proceeds Wallet	UQAJyBsSVwRTVzJgrqlQ6EgDtb6Y8gQ-_ktaJuZITH9tayNW
Collector Packages
Package	Supply	Rarity	Price
The First Dragon	1	1/1 Genesis	10 TON
Crystal Fire King	19	Mythic	5 TON
Golden Sovereign	60	Legendary	2 TON
Sapphire Guardian	120	Epic	1 TON
Crystal Wing	300	Rare	0.5 TON
Ember Hatchling	500	Common	0.1 TON
Repository Structure
dragon-city-nft/
├── README.md
├── collection.json
├── packages.json
├── attributes.json
├── config.json
├── package.json
├── tonconnect-manifest.json
├── assets/
│   ├── collection.png
│   └── items/
│       ├── 1.json ... 1000.json
│       └── 1.png ... 1000.png
├── contracts/
│   ├── NftCollection.tact
│   └── NftItem.tact
└── scripts/
    ├── validate-collection.mjs
    └── validate-metadata.mjs
Public URLs
Collection metadata: https://raw.githubusercontent.com/Holuwadamilare-gif/dragon-city-nft/main/collection.json
Packages: https://raw.githubusercontent.com/Holuwadamilare-gif/dragon-city-nft/main/packages.json
Item metadata: https://raw.githubusercontent.com/Holuwadamilare-gif/dragon-city-nft/main/assets/items/{edition}.json
Item image: https://raw.githubusercontent.com/Holuwadamilare-gif/dragon-city-nft/main/assets/items/{edition}.png
https://commons.wikimedia.org/wiki/File:Dragon_city.webp
Attributes
Rarity, Package, Dragon Color, Breath, Wings, Eyes, Horns, Background, City District, Aura, Power Level, and Generation. Full distributions are in attributes.json.

Validation
npm run validate
npm run validate:metadata
Expected output:

validate:metadata OK: 1000 JSON + 1000 PNG
License
All rights reserved by Holuwadamilare Comics.

