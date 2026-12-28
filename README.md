# nostr-spambots

A public list of Nostr accounts that I (Oscar) have marked as spambots.

This is **my personal list**: accounts I muted by hand after reviewing them. Nobody is added automatically. Use it if it helps you; I make no promises about it.

## The source is the Nostr event

The list lives on Nostr as a [NIP-51](https://github.com/nostr-protocol/nips/blob/master/51.md) people list (kind `30000`, `d` = `spambots`, title “Spambots”), one public `p` tag per account. This repo is only a mirror: every 3 hours a GitHub Action (“Update”) reads the newest event from several relays, checks its signature and writes it here. The Action never signs or publishes anything.

**Safety checks.** The Action does not publish the list, and the run fails, if it comes out empty or shrinks by more than 30 % at once. It also fails if no valid list could be read from any relay for 7 days, so a broken mirror doesn't go unnoticed. A big drop made on purpose is published by running “Update” by hand with “Accept a big drop” (an empty list is never published).

The exact `naddr` of the list and the date of the event are in [`spambots.json`](spambots.json) (`list.naddr`, `list.date`).

## How to use it

- **Nostr apps:** follow or import the list by its `naddr` (any app that supports NIP-51 people lists or mute lists by reference).
- **Relays and scripts:** [`spambots.txt`](spambots.txt) has one `npub` per line, sorted. Raw URL:
  `https://raw.githubusercontent.com/oluengo/nostr-spambots/main/spambots.txt`
- **More detail:** [`spambots.json`](spambots.json) has each account's `npub`, hex key and the date it entered the list.

## Wrongly listed?

If you think an account is here by mistake, [open an issue](https://github.com/oluengo/nostr-spambots/issues).

## License

[MIT](LICENSE).
