# Copyright (c) 2024-2026 Elias Bachaalany
# SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#
# This file is licensed under the Human-Origin Source License v1.0.
# See LICENSE.

"""Wire encoding/decoding helpers for UiService."""

from __future__ import annotations

from . import models as m
from . import ui_pb2


def _decode_view(pb_view: ui_pb2.UiViewInfo) -> m.UiViewInfo:
    return m.UiViewInfo(
        name=pb_view.name,
        title=pb_view.title,
        sub_title=pb_view.sub_title,
        owner=pb_view.owner,
        category=pb_view.category,
        is_address=pb_view.is_address,
        is_decompiler=pb_view.is_decompiler,
        is_chooser_like=pb_view.is_chooser_like,
        visible=pb_view.visible,
        is_focused=pb_view.is_focused,
    )


def _decode_range(pb_range: ui_pb2.UiRange) -> m.UiRange:
    return m.UiRange(
        has_range=pb_range.has_range,
        start=pb_range.start,
        end=pb_range.end,
        range_count=pb_range.range_count,
        byte_count=pb_range.byte_count,
        preview_lines=list(pb_range.preview_lines),
        text=pb_range.text,
    )


def decode_ui_context(pb: ui_pb2.GetUiContextResponse) -> m.UiContextResponse:
    code_ctx = m.UiCodeContext()
    if pb.HasField("code_context"):
        c = pb.code_context
        fn = (
            m.UiFunctionRef(
                name=c.function.name,
                start=c.function.start,
                end=c.function.end,
                size=c.function.size,
            )
            if c.HasField("function")
            else None
        )
        blk = (
            m.UiBlockRef(name=c.block.name, start=c.block.start, end=c.block.end)
            if c.HasField("block")
            else None
        )
        dc = (
            m.UiDecompilerContext(
                line_number=c.decompiler.line_number,
                char_pos=c.decompiler.char_pos,
                token_text=c.decompiler.token_text,
                selected_text=c.decompiler.selected_text,
                highlighted_text=c.decompiler.highlighted_text,
                has_function_entry=c.decompiler.has_function_entry,
                function_entry=c.decompiler.function_entry,
            )
            if c.HasField("decompiler")
            else None
        )
        code_ctx = m.UiCodeContext(
            has_address=c.has_address,
            addr=c.addr,
            address_space=c.address_space,
            location_kind=c.location_kind,
            source=c.source,
            function=fn,
            block=blk,
            decompiler=dc,
        )
    prog = (
        m.UiProgramContext(
            project_path=pb.program.project_path,
            project_name=pb.program.project_name,
            program_path=pb.program.program_path,
            program_name=pb.program.program_name,
            sha256=pb.program.sha256,
            has_image_base=pb.program.has_image_base,
            image_base=pb.program.image_base,
        )
        if pb.HasField("program")
        else None
    )
    return m.UiContextResponse(
        available=pb.available,
        source=pb.source,
        timestamp_ms=pb.timestamp_ms,
        sequence=pb.sequence,
        error=pb.error,
        focused_view=_decode_view(pb.focused_view) if pb.HasField("focused_view") else None,
        open_views=[_decode_view(v) for v in pb.open_views],
        code_context=code_ctx,
        selection=_decode_range(pb.selection) if pb.HasField("selection") else m.UiRange(),
        highlight=_decode_range(pb.highlight) if pb.HasField("highlight") else m.UiRange(),
        program=prog,
    )


def encode_navigate_request(req: m.NavigateUiRequest) -> ui_pb2.NavigateUiRequest:
    return ui_pb2.NavigateUiRequest(
        target_kind=req.target_kind,
        has_addr=req.has_addr,
        addr=req.addr,
        address_space=req.address_space,
        name=req.name,
        view=req.view,
        bring_to_front=req.bring_to_front,
        has_selection=req.has_selection,
        selection_start=req.selection_start,
        selection_end=req.selection_end,
    )


def decode_navigate_response(pb: ui_pb2.NavigateUiResponse) -> m.NavigateUiResponse:
    return m.NavigateUiResponse(
        navigated=pb.navigated,
        resolved_view=pb.resolved_view,
        has_addr=pb.has_addr,
        resolved_addr=pb.resolved_addr,
        diagnostic=pb.diagnostic,
    )
