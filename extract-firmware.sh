#!/bin/bash
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
BINDIR="$SCRIPT_DIR"
. "$BINDIR/common.inc"

IMG=""
DIR=""
LAYOUT_CANDIDATE="${FMK_LAYOUT_CANDIDATE:-}"
LEGACY_LAYOUT=0
POSITIONAL=()

usage()
{
	printf "Usage: %s <firmware image> [working directory] [--candidate N | --legacy-layout]\n\n" "$0"
	printf "  --candidate N    explicitly select a layout candidate (1-based)\n"
	printf "  --legacy-layout  use the old first-filesystem heuristic for unsupported images\n"
}

while [ $# -gt 0 ]; do
	case "$1" in
		-h|--help)
			usage
			exit 0
			;;
		--candidate|--layout-candidate)
			if [ $# -lt 2 ]; then
				echo "ERROR: $1 requires a candidate number"
				exit 1
			fi
			LAYOUT_CANDIDATE="$2"
			shift 2
			;;
		--candidate=*|--layout-candidate=*)
			LAYOUT_CANDIDATE="${1#*=}"
			shift
			;;
		--legacy-layout|--no-layout-check)
			LEGACY_LAYOUT=1
			shift
			;;
		--)
			shift
			while [ $# -gt 0 ]; do
				POSITIONAL+=("$1")
				shift
			done
			;;
		-*)
			echo "ERROR: unknown option: $1"
			usage
			exit 1
			;;
		*)
			POSITIONAL+=("$1")
			shift
			;;
	esac
done

IMG="${POSITIONAL[0]}"
DIR="${POSITIONAL[1]}"

if [ "${DIR}" = "" ]; then
	DIR="fmk"
fi

# Need to extract file systems as ROOT
if [ "$(id -ru)" != "0" ]; then
	SUDO="sudo"
else
	SUDO=""
fi

# Make sure we're operating out of the FMK directory
cd "$SCRIPT_DIR" || exit 1

# Source in/Import shared settings. ${DIR} MUST be defined prior to this!
. ./shared-ng.inc

printf "Firmware Mod Kit (extract) ${VERSION}, (c)2011-2013 Craig Heffner, Jeremy Collake\n\n"

# Check usage
if [ "${IMG}" = "" ]; then
	usage
	exit 1
fi

IMG=$(readlink -f "$IMG")
DIR=$(readlink -f "$DIR")

if [ ! -f "${IMG}" ]; then
	echo "File does not exist!"
	exit 1
fi

if [ -e "${DIR}" ]; then
	echo "Directory ${DIR} already exists! Quitting..."
	exit 1
fi

# Get the size, in bytes, of the target firmware image
FW_SIZE=$(stat -c %s "${IMG}" 2>/dev/null || wc -c < "${IMG}")

LAYOUT_JSON_TMP=$(mktemp "${TMPDIR:-/tmp}/fmk-layout-json.XXXXXX") || exit 1
LAYOUT_ENV_TMP=$(mktemp "${TMPDIR:-/tmp}/fmk-layout-env.XXXXXX") || exit 1
cleanup_layout_tmp()
{
	rm -f "${LAYOUT_JSON_TMP}" "${LAYOUT_ENV_TMP}"
}
trap cleanup_layout_tmp EXIT

if [ "${LEGACY_LAYOUT}" = "0" ]; then
	LAYOUT_TOOL_ARGS=()
	if [ "${LAYOUT_CANDIDATE}" != "" ]; then
		LAYOUT_TOOL_ARGS+=(--select "${LAYOUT_CANDIDATE}")
	fi
	"${SCRIPT_DIR}/firmware_layout.py" \
		--json-output "${LAYOUT_JSON_TMP}" \
		--env-output "${LAYOUT_ENV_TMP}" \
		"${LAYOUT_TOOL_ARGS[@]}" "${IMG}"
	LAYOUT_RC=$?
	if [ "${LAYOUT_RC}" -ne 0 ]; then
		if [ "${LAYOUT_RC}" = "2" ]; then
			echo ""
			echo "Layout is ambiguous. No partition layout was assumed."
			echo "Choose one of the candidates with --candidate N, or use --legacy-layout explicitly."
		elif [ "${LAYOUT_RC}" = "4" ]; then
			echo ""
			echo "Layout analysis failed (invalid image or candidate number)."
		else
			echo ""
			echo "Unable to infer a trustworthy partition layout."
			echo "Use --legacy-layout only if you have independently verified the old heuristic."
		fi
		exit "${LAYOUT_RC}"
	fi
fi

Build_Tools

# Create output directories
mkdir -p "${DIR}/logs"
mkdir -p "${DIR}/image_parts"

echo "Scanning firmware..."

# Log binwalk results to the ${BINLOG} file, disable default filters, exclude invalid results,
# and search only for trx, uimage, dlob, squashfs, and cramfs results.
#${BINWALK} -f "${BINLOG}" -d -x invalid -y trx -y uimage -y dlob -y squashfs -y cramfs "${IMG}"
${BINWALK} -f "${BINLOG}" "${IMG}"

# Header image offset is ALWAYS 0. Header checksums are simply updated by build-ng.sh.
HEADER_IMAGE_OFFSET=0

if [ "${LEGACY_LAYOUT}" = "0" ]; then
	cp "${LAYOUT_JSON_TMP}" "${LOGS}/layout.json"
	. "${LAYOUT_ENV_TMP}"

	HEADER_OFFSET="${LAYOUT_CONTAINER_OFFSET}"
	HEADER_TYPE="${LAYOUT_CONTAINER_TYPE}"
	HEADER_SIZE="${LAYOUT_CONTAINER_HEADER_SIZE}"
	FS_OFFSET="${LAYOUT_ROOTFS_OFFSET}"
	FS_TYPE="${LAYOUT_ROOTFS_TYPE}"
	FS_COMPRESSION="${LAYOUT_ROOTFS_COMPRESSION}"
	FS_BLOCKSIZE="${LAYOUT_ROOTFS_BLOCKSIZE}"
	ENDIANESS="${LAYOUT_ROOTFS_ENDIANESS}"
	FOOTER_OFFSET="${LAYOUT_FOOTER_OFFSET}"
	FOOTER_SIZE="${LAYOUT_FOOTER_SIZE}"

	if { [ "${FS_TYPE}" = "squashfs" ] && { [ -z "${FS_COMPRESSION}" ] || [ "${FS_COMPRESSION}" = "unknown" ]; }; }; then
		FS_COMPRESSION="lzma"
	fi
else
	echo "WARNING: using legacy binwalk-only layout heuristic (--legacy-layout)"

	# Set Internal Field Separator (IFS) via two lines to newline only (bashism would be $'\n')
	IFS='
'

	# Loop through binwalk log file
	for LINE in IFS='
'$(sort -n ${BINLOG} | grep -v -e '^DECIMAL' -e '^---')
	 do
		# Get decimal file offset and the first word of the description
		OFFSET=$(echo ${LINE} | awk '{print $1}')
		DESCRIPTION=$(echo ${LINE} | awk '{print tolower($3)}')

		# Offset 0 is firmware header
		if [ "${OFFSET}" = "0" ]; then
			HEADER_OFFSET=${OFFSET}
			HEADER_TYPE=${DESCRIPTION}
			HEADER_SIZE=$(echo ${LINE} | sed -e 's/.*header size: //' | cut -d' ' -f1)
			HEADER_IMAGE_SIZE=$(echo ${LINE} | sed -e 's/.*image size: //' | cut -d' ' -f1)

		# Check to see if this line is a file system entry
		elif [ "$(echo ${LINE} | grep -i filesystem)" != "" ]
		 then
			FS_OFFSET=${OFFSET}
			FS_TYPE=${DESCRIPTION}

			# Need to know endianess for re-assembly
			if [ "$(echo ${LINE} | grep -i 'big endian')" != "" ]; then
				ENDIANESS="-be"
			else
				ENDIANESS="-le"
			fi

			# Check for compression type of the file system. Default to LZMA
			if [ "$(echo ${LINE} | grep -i 'gzip')" != "" ];  then
				FS_COMPRESSION="gzip"
			elif [ "$(echo ${LINE} | grep -i 'xz')" != "" ];  then
				FS_COMPRESSION="xz"
			else
				FS_COMPRESSION="lzma"
			fi

			# Check for a block size (used only by squashfs)
			if [ "$(echo ${LINE} | grep -i 'blocksize')" != "" ]; then
				set -f
				IFS=,
				for fsparam in ${LINE}
				do
					if [[ $fsparam = *blocksize* ]]; then
					  fsparam="${fsparam##*blocksize: }"
					  FS_BLOCKSIZE="${fsparam%* bytes}"
					  break
					fi
				done
			fi
			set +f; unset IFS
		fi
	done

	FOOTER_SIZE=0
	FOOTER_OFFSET=0

	FOOTER_DUMP=$(mktemp "${TMPDIR:-/tmp}/fmk-footer.XXXXXX") || exit 1
	hexdump -C "$IMG" | tail -11 | sed -n '/^*/,$p' > "${FOOTER_DUMP}"
	FOOTER_FIRST=$((16#$(head -2 "${FOOTER_DUMP}" | tail -1 | awk '{print $1}')))
	FOOTER_LAST=$((16#$(tail -1 "${FOOTER_DUMP}")))
	FOOTER_SIZE=$(($FOOTER_LAST - $FOOTER_FIRST))
	rm -f "${FOOTER_DUMP}"

	if [ "${FOOTER_SIZE}" != "0" ]; then
		FOOTER_OFFSET=$((${FW_SIZE}-${FOOTER_SIZE}))
	else
		FOOTER_OFFSET=${FW_SIZE}
	fi
fi

if [ "${FS_OFFSET}" = "" ]; then
	echo "ERROR: No supported file system found! Aborting..."
	rm -rf "${DIR}"
	exit 1
fi

HEADER_IMAGE_SIZE=$((${FS_OFFSET}-${HEADER_IMAGE_OFFSET}))
if [ "${HEADER_IMAGE_SIZE}" -le 0 ] || [ "${FOOTER_OFFSET}" -lt "${FS_OFFSET}" ] || [ "${FOOTER_OFFSET}" -gt "${FW_SIZE}" ]; then
	echo "ERROR: Inconsistent partition offsets (header=${HEADER_IMAGE_OFFSET}, filesystem=${FS_OFFSET}, footer=${FOOTER_OFFSET}, size=${FW_SIZE})"
	rm -rf "${DIR}"
	exit 1
fi

ROOTFS_EXTRACT_SIZE=$((${FOOTER_OFFSET}-${FS_OFFSET}))

# Extract the header + image up to the file system
echo "Extracting ${HEADER_IMAGE_SIZE} bytes of ${HEADER_TYPE} header image at offset ${HEADER_IMAGE_OFFSET}"
dd if="${IMG}" of="${HEADER_IMAGE}" bs=4096 iflag=skip_bytes,count_bytes skip="${HEADER_IMAGE_OFFSET}" count="${HEADER_IMAGE_SIZE}" 2>/dev/null

echo "Extracting ${FS_TYPE} file system at offset ${FS_OFFSET} (${ROOTFS_EXTRACT_SIZE} bytes)"
dd if="${IMG}" of="${FSIMG}" bs=4096 iflag=skip_bytes,count_bytes skip="${FS_OFFSET}" count="${ROOTFS_EXTRACT_SIZE}" 2>/dev/null

if [ "${FOOTER_SIZE}" -gt 0 ]; then
	echo "Extracting ${FOOTER_SIZE} byte footer at offset ${FOOTER_OFFSET}"
	dd if="${IMG}" of="${FOOTER_IMAGE}" bs=4096 iflag=skip_bytes,count_bytes skip="${FOOTER_OFFSET}" count="${FOOTER_SIZE}" 2>/dev/null
fi

# Log the parsed values to the CONFLOG for use when re-building the firmware
echo "FW_SIZE='${FW_SIZE}'" > ${CONFLOG}
echo "HEADER_TYPE='${HEADER_TYPE}'" >> ${CONFLOG}
echo "HEADER_SIZE='${HEADER_SIZE}'" >> ${CONFLOG}
echo "HEADER_IMAGE_SIZE='${HEADER_IMAGE_SIZE}'" >> ${CONFLOG}
echo "HEADER_IMAGE_OFFSET='${HEADER_IMAGE_OFFSET}'" >> ${CONFLOG}
echo "FOOTER_SIZE='${FOOTER_SIZE}'" >> ${CONFLOG}
echo "FOOTER_OFFSET='${FOOTER_OFFSET}'" >> ${CONFLOG}
echo "FS_TYPE='${FS_TYPE}'" >> ${CONFLOG}
echo "FS_OFFSET='${FS_OFFSET}'" >> ${CONFLOG}
echo "FS_COMPRESSION='${FS_COMPRESSION}'" >> ${CONFLOG}
echo "FS_BLOCKSIZE='${FS_BLOCKSIZE}'" >> ${CONFLOG}
echo "ENDIANESS='${ENDIANESS}'" >> ${CONFLOG}
echo "LAYOUT_JSON='${LOGS}/layout.json'" >> ${CONFLOG}
echo "LAYOUT_CANDIDATE='${LAYOUT_CANDIDATE}'" >> ${CONFLOG}

# Extract the file system and save the MKFS variable to the CONFLOG
case ${FS_TYPE} in
	"squashfs")
		echo "Extracting squashfs files..."
		FS_ARGS=""
		FS_MKFS=$(${SUDO} ./unsquashfs_all.sh "${FSIMG}" "${ROOTFS}" 2>/dev/null | grep MKFS)
		echo ${FS_MKFS} >> "${CONFLOG}"
		MKFS=$(echo ${FS_MKFS} | awk  -F"[=]" '{print $2}' | sed 's/\"//g')
		if [ "${MKFS}" != "" ]; then
		    MKFS_DIR=$(dirname ${MKFS})
		    UNSQUASHFS="${MKFS_DIR}/unsquashfs"
		    if [ -x "${UNSQUASHFS}" ]; then
		        #Xattrs are not stored
		        Xattrs=$(${UNSQUASHFS} -s ${FSIMG} | grep -i Xattrs)
		        if [ "${Xattrs}" != "" ]; then
		            if [ "$(echo ${Xattrs} | grep -i not)" != "" ]; then
		                echo "COMP_XZ_XATTRS='-no-xattrs'" >> ${CONFLOG}
		            fi
		        fi
		        #Number of ids 5
		        NumOfIds=$(${UNSQUASHFS} -s ${FSIMG} | grep -i "Number of ids")
		        if [ "${NumOfIds}" != "" ]; then
		            if [ "$(echo ${NumOfIds} | grep -P '\d+' -o)" = "1" ]; then
		                echo "COMP_XZ_ALL_ROOT='-all-root'" >> ${CONFLOG}
		            fi
		        fi		
		    fi	
		fi
		if [ "${FS_COMPRESSION}" = "xz" ]; then
		    if [ "$(echo $MKFS | grep 'squashfs-4.2')" != "" ]; then
		        typeset -u XZ_MAGIC
		        #FD377A585A xz block magic 7zXZ, '-noappend' offset is 96 without '-noappend' offeset is 106
		        XZ_MAGIC=$(dd if="${FSIMG}" bs=1 count=5 skip=96 2>/dev/zero | xxd -p)
		        if [ "${XZ_MAGIC}" = "FD377A585A" ]; then
		            FS_ARGS="${FS_ARGS} -noappend"
		            echo "FS_ARGS='${FS_ARGS}'" >> ${CONFLOG}		        		        
		        fi		        
		    fi
		fi
		;;
	"cramfs")
		echo "Extracting CramFS file system..."
		${SUDO} ./uncramfs_all.sh "${FSIMG}" "${ROOTFS}" ${ENDIANESS} 2>/dev/null | grep MKFS >> "${CONFLOG}"
		;;
	"yaffs")
		echo "Extracting YAFFS file system..."
		${SUDO} ./src/yaffs2utils/unyaffs2 "${FSIMG}" "${ROOTFS}" 2>/dev/null 
		echo "MKFS='./src/yaffs2utils/mkyaffs2'" >> "${CONFLOG}"
		;;
	"jffs2")
		echo "Extracting JFFS2 file system..."
		${SUDO} ./src/jffs2/unjffs2 "${FSIMG}" 1>&2 2>/dev/null
		# unjffs2 extracts to hard-coded directory of 'rootfs'
		if [ -e "rootfs" ]
		then
			${SUDO} mv rootfs "${ROOTFS}"
		fi
		echo "MKFS='./src/jffs2/mkfs.jffs2'" >> "${CONFLOG}"
		;;
	*)
		echo "Unsupported file system '${FS_TYPE}'! Quitting..."
		rm -rf "${DIR}"
		exit 1
		;;
esac

# Check if file system extraction was successful
if [ ${?} -eq 0 ]; then
	echo "Firmware extraction successful!"
	echo "Firmware parts can be found in '${DIR}/*'"
else
	echo "Firmware extraction failed!"
	rm -rf "${DIR}"
	exit 1
fi

exit 0
