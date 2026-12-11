# age-vanity-keygen

This tool generates [age](https://github.com/FiloSottile/age)
post-quantum hybrid ML-KEM-768 + X25519 (or classic X25519)
identity with a recipient that has a specified prefix.
The output is identical to `age-keygen`.

Compared to [similar tools](#similar-tools), it uses the fastest search algorithm, see [vanity25519](https://github.com/AlexanderYastrebov/vanity25519) for algorithm implementation 🚀

## Usage

Install the tool locally and run:
```console
$ go install github.com/AlexanderYastrebov/age-vanity-keygen@latest

$ age-vanity-keygen -h

$ age-vanity-keygen -o key.txt 23456
Found age1pq123456... in 14s after 51031205 attempts (3752894 attempts/s)
Public key: age1pq123456[... 1947 more characters ...]

$ age-keygen -y < key.txt
age1pq123456[... 1947 more characters ...]
```

or use the Docker image:
```console
$ docker pull ghcr.io/alexanderyastrebov/age-vanity-keygen:latest
$ docker run  ghcr.io/alexanderyastrebov/age-vanity-keygen:latest 23456
```

## Performance

The tool checks ~3'700'000 keys per second on a laptop.
In practice, it finds a 5-character prefix within a minute.
Each additional character increases search time by a factor of 32.

## Similar tools

* [vanity-rage](https://github.com/siltyy/vanity-rage)
* [vanity-age](https://github.com/yawning/vanity-age)
* [vanity-age-keygen](https://codeberg.org/RachaelAva1024/vanity-age-keygen)
