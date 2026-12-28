# RillRoute 部署与卸载

从同一个 Release 下载对应产物与 SHA256SUMS.txt。在 Linux 下载目录执行 `sha256sum --ignore-missing -c SHA256SUMS.txt`，确认目标文件显示 OK。校验和用于发现损坏，仍须信任发布来源。首次部署先用 `rillroute -t -d DIR -f FILE` 校验配置。默认模板仅在本机监听 7890。

## Linux systemd

以管理员身份操作。以下示例假定已将对应架构的 XZ 解压成当前目录的 rillroute，系统有 useradd。首次部署时创建专用系统账户。

~~~sh
useradd --system --user-group --home-dir /var/lib/rillroute --shell /usr/sbin/nologin rillroute
install -m755 rillroute /usr/bin/rillroute
install -d -m750 -g rillroute /etc/rillroute
install -m640 -g rillroute configs/minimal.yaml /etc/rillroute/config.yaml
install -m644 packaging/systemd/rillroute.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now rillroute
systemctl reload rillroute
journalctl -u rillroute -n 30
~~~

工作目录由 StateDirectory 创建。配置与 CA 文件须允许服务账户读取。默认禁用特权能力及物理设备。需要 TPROXY 或创建 TUN 时使用全功能构建，按需用 systemctl edit rillroute 增加以下配置。

~~~ini
[Service]
CapabilityBoundingSet=CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_ADMIN
~~~

TUN 还需设置 `PrivateDevices=no`、`DevicePolicy=closed` 和 `DeviceAllow=/dev/net/tun rw`。低位端口视系统设置另需 CAP_NET_BIND_SERVICE。由宿主配置策略路由及防火墙。修改单元后 daemon-reload 并 restart。卸载时执行 `systemctl disable --now rillroute`，移除上述服务文件与二进制，再执行 daemon-reload。按需备份配置和状态。

## OpenWrt

先用 `opkg print-architecture` 或 `apk --print-arch` 确认设备接受包的架构标识。发布包覆盖 aarch64_generic（默认档）、arm_cortex-a7_neon-vfpv4（ARMv7 硬浮点全功能档）、x86_64（全功能档）。不匹配时不要强制安装。先备份已有配置。以下以 x86_64 为例，按当前固件包管理器二选一。APK v3 本地包未签名，仅对已核验来源与哈希的文件使用 --allow-untrusted。

~~~sh
opkg install ./rillroute_0.6.0-r1_x86_64.ipk
# 或
apk add --allow-untrusted ./rillroute_0.6.0-r1_x86_64.apk
~~~

~~~sh
/etc/init.d/rillroute enable
/etc/init.d/rillroute start
/etc/init.d/rillroute reload
logread -e rillroute
~~~

服务读取 /etc/rillroute/config.yaml，工作目录 /etc/rillroute/state。频繁更新时注意闪存写入量。卸载前执行 `/etc/init.d/rillroute stop` 和 `/etc/init.d/rillroute disable`，再执行 `opkg remove rillroute` 或 `apk del rillroute`。配置及运行缓存请单独备份和清理。

在 x86_64 Linux 上准备 Docker、xz 和原始 Release 文件，在仓库根目录运行 `sh packaging/openwrt/build.sh 0.6.0 /path/to/dist`。构建容器按摘要固定，离线打包，核对 ELF 架构、版本、元数据、解包权限和内容。相同输入可重复构建。

## Docker

将对应 Linux 静态 ELF 放在 bin/amd64/rillroute、bin/arm64/rillroute 或 bin/armv7/rillroute。使用仓库根目录作为构建上下文，生产配置和私钥放在上下文之外。单架构示例使用 Linux 主机网络，仅允许主机访问默认回环端口。

~~~sh
docker build -f packaging/docker/Dockerfile -t rillroute:0.6.0 .
docker run --rm rillroute:0.6.0 -t
docker run -d --name rr --network host --read-only --cap-drop ALL \
  -v /etc/rillroute:/etc/rillroute:ro -v /srv/rillroute:/var/lib/rillroute \
  rillroute:0.6.0
docker kill --signal HUP rr
docker stop rr
docker rm rr
~~~

预先创建 /srv/rillroute 并将其属主设为 65532:65532，确保配置能由同一 UID 读取。多架构构建可使用 `docker buildx build --platform linux/amd64,linux/arm64,linux/arm/v7 -f packaging/docker/Dockerfile --output type=oci,dest=/tmp/rillroute.tar .`。镜像从 scratch 构建，默认无 shell。CA 文件可挂载到工作目录下的 ca-certificates.crt。

## 重载与恢复

CLI 通过 -d 指定工作目录。SIGHUP 和控制器重载均读取文件和 providers 子目录的有效缓存。没有有效缓存时远端规则异步生效，首次下载前请确保兜底路由符合访问策略。过期文件不作为离线兜底。详见[配置说明](configuration.md)。
