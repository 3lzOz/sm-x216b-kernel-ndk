#!/usr/bin/env bash
set -euo pipefail

SOURCE_MODE="${SOURCE_MODE:-auto}"
DEVICE_MODEL="${DEVICE_MODEL:-SM-X216B}"
REGION_CSC="${REGION_CSC:-EGY}"
FIRMWARE_VERSION="${FIRMWARE_VERSION:-X216BXXSEEZK3/X216BOJMEEZK3/X216BXXSEEZK2/X216BXXSEEZK3}"
MANUAL_URL="${MANUAL_URL:-}"
LOCAL_FILE="${LOCAL_FILE:-firmware/boot.img}"
WORK_DIR="${WORK_DIR:-work}"

RAW_DIR="${WORK_DIR}/raw"
OUT_DIR="${WORK_DIR}/extracted"

rm -rf "${WORK_DIR}"
mkdir -p "${RAW_DIR}" "${OUT_DIR}"

extract_from_tar() {
  local tar_file="$1"
  echo "[*] Listing boot/kernel images inside ${tar_file}..."
  local members
  members=$(tar -tf "${tar_file}" | grep -E '(^|/)(boot|init_boot|vendor_boot)\.img(\.lz4)?$' || true)
  if [ -z "${members}" ]; then
    echo "::error::No boot.img / init_boot.img / vendor_boot.img found in ${tar_file}"
    tar -tf "${tar_file}" | head -n 40
    exit 1
  fi

  echo "[*] Extracting targeted images only (skipping multi-GB super.img):"
  echo "${members}"
  # shellcheck disable=SC2086
  tar -xf "${tar_file}" -C "${OUT_DIR}" --transform='s|.*/||' ${members}
}

extract_from_zip() {
  local zip_file="$1"
  echo "[*] Inspecting ZIP archive: ${zip_file}"
  local ap_member
  ap_member=$(unzip -Z1 "${zip_file}" | grep -E '^AP_.*\.tar(\.md5)?$' | head -n 1 || true)
  if [ -n "${ap_member}" ]; then
    echo "[*] Extracting only ${ap_member} from ZIP..."
    unzip -oj "${zip_file}" "${ap_member}" -d "${RAW_DIR}"
    local ap_path="${RAW_DIR}/$(basename "${ap_member}")"
    extract_from_tar "${ap_path}"
    rm -f "${ap_path}"
  else
    echo "[*] No AP_*.tar.md5 inside ZIP; looking for boot.img / Image directly..."
    unzip -oj "${zip_file}" '*boot*.img*' '*Image*' -d "${OUT_DIR}" || unzip -oj "${zip_file}" -d "${OUT_DIR}"
  fi
}

process_input_file() {
  local input_file="$1"
  local lower_name
  lower_name=$(basename "${input_file}" | tr '[:upper:]' '[:lower:]')
  local file_desc
  file_desc=$(file -b "${input_file}")
  echo "[*] Processing input: ${input_file} (${file_desc})"

  case "${lower_name}" in
    *.zip)
      extract_from_zip "${input_file}"
      ;;
    *.tar|*.tar.md5)
      extract_from_tar "${input_file}"
      ;;
    *.lz4)
      local out_name="${OUT_DIR}/$(basename "${input_file%.lz4}")"
      echo "[*] Decompressing LZ4 -> ${out_name}"
      lz4 -dc "${input_file}" > "${out_name}"
      ;;
    *)
      if echo "${file_desc}" | grep -qi 'Zip archive'; then
        extract_from_zip "${input_file}"
      elif echo "${file_desc}" | grep -qi 'tar archive'; then
        extract_from_tar "${input_file}"
      elif echo "${file_desc}" | grep -qi 'LZ4'; then
        lz4 -dc "${input_file}" > "${OUT_DIR}/boot.img"
      else
        cp "${input_file}" "${OUT_DIR}/$(basename "${input_file}")"
      fi
      ;;
  esac
}

case "${SOURCE_MODE}" in
  auto)
    echo "[*] Mode: auto (Samsung FUS via samloader-rs)"
    echo "    Model   : ${DEVICE_MODEL}"
    echo "    Region  : ${REGION_CSC}"
    echo "    Version : ${FIRMWARE_VERSION}"

    AP_DIR="${RAW_DIR}/ap"
    mkdir -p "${AP_DIR}"

    samloader download \
      --model "${DEVICE_MODEL}" \
      --region "${REGION_CSC}" \
      --version "${FIRMWARE_VERSION}" \
      --select ap \
      --out-dir "${AP_DIR}" \
      --force

    AP_TAR=$(find "${AP_DIR}" -type f \( -name 'AP_*.tar.md5' -o -name 'AP_*.tar' \) | head -n 1 || true)
    if [ -z "${AP_TAR}" ]; then
      echo "::error::AP tar archive was not found after samloader download"
      find "${AP_DIR}" -maxdepth 3 -ls
      exit 1
    fi

    extract_from_tar "${AP_TAR}"
    echo "[*] Cleaning up large AP archive to preserve runner disk space..."
    rm -rf "${AP_DIR}"
    ;;

  url)
    if [ -z "${MANUAL_URL}" ]; then
      echo "::error::source_mode is 'url' but manual_url input is empty!"
      exit 1
    fi
    echo "[*] Mode: url (${MANUAL_URL})"
    URL_BASENAME=$(basename "${MANUAL_URL%%\?*}")
    [ -z "${URL_BASENAME}" ] && URL_BASENAME="downloaded_input.bin"
    DL_PATH="${RAW_DIR}/${URL_BASENAME}"
    curl -fL --retry 3 -o "${DL_PATH}" "${MANUAL_URL}"
    process_input_file "${DL_PATH}"
    rm -f "${DL_PATH}"
    ;;

  local)
    if [ ! -f "${LOCAL_FILE}" ]; then
      echo "::error::Local file not found: ${LOCAL_FILE}"
      exit 1
    fi
    echo "[*] Mode: local (${LOCAL_FILE})"
    process_input_file "${LOCAL_FILE}"
    ;;

  *)
    echo "::error::Unknown SOURCE_MODE: ${SOURCE_MODE}"
    exit 1
    ;;
esac

# Decompress any extracted .lz4 images inside OUT_DIR
shopt -s nullglob
for lz4_img in "${OUT_DIR}"/*.lz4; do
  target="${lz4_img%.lz4}"
  echo "[*] Decompressing ${lz4_img} -> ${target}"
  lz4 -dc "${lz4_img}" > "${target}"
  rm -f "${lz4_img}"
done
shopt -u nullglob

echo "[*] Final extracted artifacts in ${OUT_DIR}:"
ls -lh "${OUT_DIR}"
