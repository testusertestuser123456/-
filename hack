2で】鍵を作る
手順2. すでにsftp_keyがある場合は、2行目だけ実行します。表示された1行をコピーします。
ssh-keygen -t ed25519 -f ~/.ssh/sftp_key -C sftp
cat ~/.ssh/sftp_key.pub
【1で】立てる
手順3. フォルダを作ります。
mkdir -p ~/sftp-hackmd
cd ~/sftp-hackmd
手順4. 公開鍵を登録します（'は残す）。
echo 'PASTE_PUBLIC_KEY_HERE' > authorized_keys
手順5. SFTPの設定を作ります。
cat > sftp.conf <<'EOF'
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication yes
KbdInteractiveAuthentication no
AllowUsers p4vt9ksd
AuthorizedKeysFile /etc/ssh/sftp_keys
ChrootDirectory /data
ForceCommand internal-sftp -d /files
DisableForwarding yes
EOF
手順6. Dockerfileを作ります。
cat > Dockerfile <<'EOF'
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y openssh-server && mkdir -p /run/sshd
RUN useradd -M -s /usr/sbin/nologin -p '*' p4vt9ksd
RUN mkdir -p /data/files && chown p4vt9ksd:p4vt9ksd /data/files
COPY --chmod=644 authorized_keys /etc/ssh/sftp_keys
COPY sftp.conf /etc/ssh/sshd_config.d/00-custom.conf
CMD ["sh", "-c", "echo \"p4vt9ksd:$SFTP_PASSWORD\" | chpasswd && unset SFTP_PASSWORD && exec /usr/sbin/sshd -D -e"]
EOF
手順7. docker-compose.ymlを作ります。
cat > docker-compose.yml <<'EOF'
services:
  sftp:
    build: .
    restart: unless-stopped
    environment:
      SFTP_PASSWORD: ${SFTP_PASSWORD:?Please set SFTP_PASSWORD in .env}
    ports:
      - "2223:22"
    volumes:
      - sftp_files:/data/files

  database:
    image: postgres:17-alpine
    restart: unless-stopped
    environment:
      POSTGRES_USER: hedgedoc
      POSTGRES_PASSWORD: ${DB_PASSWORD:?Please set DB_PASSWORD in .env}
      POSTGRES_DB: hedgedoc
    volumes:
      - database:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U hedgedoc"]
      interval: 5s
      retries: 20

  hedgedoc:
    image: quay.io/hedgedoc/hedgedoc:1.12.3
    restart: unless-stopped
    depends_on:
      database:
        condition: service_healthy
    environment:
      CMD_DB_URL: postgres://hedgedoc:${DB_PASSWORD}@database:5432/hedgedoc
      CMD_DOMAIN: 192.16.35.132
      CMD_URL_ADDPORT: "true"
      CMD_SESSION_SECRET: ${SESSION_SECRET:?Please set SESSION_SECRET in .env}
      CMD_ALLOW_ANONYMOUS: "false"
      CMD_ALLOW_EMAIL_REGISTER: "true"
    ports:
      - "3000:3000"
    volumes:
      - uploads:/hedgedoc/public/uploads

volumes:
  sftp_files:
  database:
  uploads:
EOF
手順8. パスワードを自動で作ります。1回だけ実行してください。
echo "SFTP_PASSWORD=$(openssl rand -hex 12)" > .env
echo "DB_PASSWORD=$(openssl rand -hex 16)" >> .env
echo "SESSION_SECRET=$(openssl rand -hex 32)" >> .env
grep SFTP_PASSWORD .env
表示された=の後ろが、SFTPのパスワードです。控えておきます。
手順9. 起動します。3つともUpなら成功です。
docker compose up -d --build
docker compose ps
【2で】使う
手順10. SFTPに入ります。どちらか好きなほうで構いません。
鍵の場合：
sftp -i ~/.ssh/sftp_key -P 2223 p4vt9ksd@192.16.35.132
パスワードの場合：
sftp -o PubkeyAuthentication=no -P 2223 p4vt9ksd@192.16.35.132
put ファイル名で送信、get ファイル名で受信、exitで終了です。
手順11. ブラウザでhttp://192.16.35.132:3000を開き、メールアドレスとパスワードを登録してログインします。
【3やほかの端末で】使う
手順12. パスワードで入るなら準備は不要で、手順10と同じです。鍵で入るなら、2の~/.ssh/sftp_keyをその端末の~/.ssh/にコピーし、次を実行してから手順10を行います。
chmod 600 ~/.ssh/sftp_key
【1で】仕上げ
手順13. HedgeDocに全員が登録できたら、新規登録を止めます。
cd ~/sftp-hackmd
sed -i 's/CMD_ALLOW_EMAIL_REGISTER: "true"/CMD_ALLOW_EMAIL_REGISTER: "false"/' docker-compose.yml
docker compose up -d
注意点
SFTPは全員が同じユーザーなので、鍵かパスワードを持つ人は、全ファイルを見たり消したりできます。
HedgeDocは暗号化なしのhttpです。1がインターネットから見えるなら、3000番の接続元を絞り、他で使っているパスワードは登録しないでください。
止まったら、手順の番号とエラーを送ってください（.envの中身と秘密鍵は送らないでください）。
