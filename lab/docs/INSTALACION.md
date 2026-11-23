# Instalación del laboratorio

El prototipo se ejecutó en WSL2 con Ubuntu 26.04, 6 vCPU y 3.8 GB de memoria
asignada a la distribución. Ubuntu 26.04 ya no empaqueta Snort, por lo que se
compiló desde el código fuente publicado en GitHub.

## 1. Dependencias del sistema

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake pkg-config bison flex libfl-dev \
  libpcap-dev libpcre2-dev libdumbnet-dev zlib1g-dev uuid-dev libssl-dev \
  libhwloc-dev libluajit-5.1-dev libunwind-dev liblzma-dev libdaq-dev \
  nftables tcpdump nmap hydra sshpass openssh-server python3 python3-yaml \
  python3-matplotlib iproute2
```

## 2. libdaq 3.0.29

Snort 3.13 exige libdaq 3.0; la versión empaquetada en Ubuntu es 2.0 y no es
compatible.

```bash
cd /opt/src
curl -fsSL -o libdaq.tar.gz \
  https://github.com/snort3/libdaq/archive/refs/tags/v3.0.29.tar.gz
tar xzf libdaq.tar.gz
cd libdaq-3.0.29
./bootstrap
./configure --prefix=/usr/local
make -j4
sudo make install
sudo ldconfig
```

## 3. Snort 3.13.2.0

```bash
cd /opt/src
curl -fsSL -o snort3.tar.gz \
  https://github.com/snort3/snort3/archive/refs/tags/3.13.2.0.tar.gz
tar xzf snort3.tar.gz
cd snort3-3.13.2.0
./configure_cmake.sh --prefix=/usr/local
cd build
make -j4
sudo make install
sudo ldconfig
snort -V
```

Con 3.8 GB de memoria conviene usar `-j4` o menos; con `-j6` el enlazado puede
agotar la memoria disponible.

## 4. Puesta en marcha

```bash
sudo bash scripts/setup.sh
sudo bash scripts/topology.sh up
```

La topología crea los namespaces `ext` (atacante), `client` (cliente legítimo y
orígenes del tráfico distribuido), `gw` (gateway con nftables) e `int` (servidor
SSH y HTTP). El host actúa como segmento de gestión y ejecuta el índice y los
agentes.

## 5. Verificación rápida

```bash
sudo ip netns exec ext nmap -sS -p 1-200 10.10.20.10
sudo bash scripts/run_episode.sh recon 0
python3 -m src.ingest
python3 -m src.evaluate
```

El último comando imprime la comparación entre el esquema reactivo y el
propuesto y deja las tablas y figuras en `results/`.
