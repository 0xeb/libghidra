// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
// See LICENSE.
#pragma once
#include <set>
#include <algorithm>
#include <stdexcept>
#include "libghidra/models.hpp"
#include "libghidra/status.hpp"
#include "libghidra/functions.pb.h"
namespace libghidra::client::annotation_wire {
inline constexpr const char* kWriteMethod = "libghidra.FunctionsService/SetFunctionNoReturn";
inline constexpr const char* kReadMethod = "libghidra.FunctionsService/GetFunctionFacts";
inline bool text(const std::string& s, std::size_t n) {
  return !s.empty() && s.size()<=n && s.find_first_not_of(" \t\r\n")!=std::string::npos;
}
inline bool same(const ExpectedProgramContext& a,const ExpectedProgramContext& b) {
  return a.binding_id==b.binding_id && a.modification_number==b.modification_number;
}
inline bool same(const QualifiedFunctionEntry& a,const QualifiedFunctionEntry& b) {
  return a.address_space_name==b.address_space_name && a.entry_address==b.entry_address;
}
inline bool same(const FunctionAnnotationSubject& a,const FunctionAnnotationSubject& b) {
  return same(a.entry,b.entry) && a.symbol_id==b.symbol_id;
}
inline ExpectedProgramContext context(const ::libghidra::ExpectedProgramContext& p) {
  if(!text(p.binding_id(),1024)||!p.has_modification_number())throw std::invalid_argument("incomplete source context");
  return {p.binding_id(),p.modification_number()};
}
inline FunctionAnnotationSubject subject(const ::libghidra::FunctionAnnotationSubject& p) {
  if(!p.has_entry()||!text(p.entry().address_space_name(),256)||!p.entry().has_entry_address()||!p.has_symbol_id())
    throw std::invalid_argument("incomplete actual function subject");
  return {{p.entry().address_space_name(),p.entry().entry_address()},p.symbol_id()};
}
template<class P,class Q> Status encode_identity(const Q& q,P& p,const char* profile) {
  if(!text(q.expected_context.binding_id,1024)||!q.expected_context.modification_number||
     !text(q.target.address_space_name,256)||!q.target.entry_address||!text(q.profile_id,128))
    return Status::Error(error_codes::kInvalidArgument,"original context and qualified entry required");
  if(q.profile_id!=profile)return Status::Error(error_codes::kNotSupported,"unsupported function profile");
  p.mutable_expected_context()->set_binding_id(q.expected_context.binding_id);
  p.mutable_expected_context()->set_modification_number(*q.expected_context.modification_number);
  p.mutable_target()->set_address_space_name(q.target.address_space_name);
  p.mutable_target()->set_entry_address(*q.target.entry_address);
  if(q.expected_symbol_id)p.set_expected_symbol_id(*q.expected_symbol_id);
  p.set_profile_id(q.profile_id);
  return Status::Ok();
}
inline StatusOr<::libghidra::SetFunctionNoReturnRequest> request(const SetFunctionNoReturnRequest& q) {
  ::libghidra::SetFunctionNoReturnRequest p;
  auto status=encode_identity(q,p,kFunctionNoReturnProfile);
  if(!status.ok())return StatusOr<decltype(p)>::FromError(std::move(status));
  if(!q.desired_no_return)return StatusOr<decltype(p)>::FromError(error_codes::kInvalidArgument,"desired annotation presence required");
  p.set_desired_no_return(*q.desired_no_return);
  if(q.expected_no_return)p.set_expected_no_return(*q.expected_no_return);
  if(p.ByteSizeLong()>8192)return StatusOr<decltype(p)>::FromError(error_codes::kInvalidArgument,"annotation request limit");
  return StatusOr<decltype(p)>::FromValue(std::move(p));
}
inline StatusOr<::libghidra::GetFunctionFactsRequest> request(const GetFunctionFactsRequest& q) {
  ::libghidra::GetFunctionFactsRequest p;
  auto status=encode_identity(q,p,kFunctionFactsProfile);
  if(!status.ok())return StatusOr<decltype(p)>::FromError(std::move(status));
  std::set<int> seen,required;
  for(auto group:q.groups) {
    int value=static_cast<int>(group);
    if(value<1||value>4||!seen.insert(value).second)return StatusOr<decltype(p)>::FromError(error_codes::kInvalidArgument,"distinct known facts groups required");
    p.add_groups(static_cast<::libghidra::FunctionFactsGroup>(value));
  }
  for(auto group:q.required_groups) {
    int value=static_cast<int>(group);
    if(!seen.count(value)||!required.insert(value).second)return StatusOr<decltype(p)>::FromError(error_codes::kInvalidArgument,"required groups must be a distinct subset");
    p.add_required_groups(static_cast<::libghidra::FunctionFactsGroup>(value));
  }
  if(seen.empty()||p.ByteSizeLong()>8192)return StatusOr<decltype(p)>::FromError(error_codes::kInvalidArgument,"facts request limit");
  return StatusOr<decltype(p)>::FromValue(std::move(p));
}
inline Status valid(const NoReturnMutationReport& r,const SetFunctionNoReturnRequest* q=nullptr) {
  bool base=r.profile_id==kFunctionNoReturnProfile&&r.validated_context&&r.observed_context&&r.subject&&r.effective_owner&&
    same(*r.subject,*r.effective_owner)&&r.subject->symbol_id&&r.before_no_return&&r.observed_no_return&&r.mutation_started&&
    r.observation==NoReturnObservation::kPresent&&r.observed_function_id==r.subject->symbol_id&&r.checks&&
    r.postcondition==NoReturnPostcondition::kSatisfied&&r.reason==FunctionAnnotationReason::kUnknown&&
    r.analysis==FunctionAnnotationAnalysis::kNotAwaited&&
    (r.cancellation==NoReturnCancellation::kNotObservedAtDecision||r.cancellation==NoReturnCancellation::kDeferredAfterDecision)&&
    r.validated_context->binding_id==r.observed_context->binding_id&&
    r.checks->identity_profile==FunctionFactsCoverage::kComplete&&r.checks->dependency_admission==FunctionFactsCoverage::kComplete&&
    r.checks->prior_annotation==FunctionFactsCoverage::kComplete&&r.checks->postcondition==FunctionFactsCoverage::kComplete;
  if(base&&q)base=q->desired_no_return&&same(q->expected_context,*r.validated_context)&&same(q->target,r.subject->entry)&&
    q->profile_id==r.profile_id&&(!q->expected_symbol_id||q->expected_symbol_id==r.subject->symbol_id)&&
    (!q->expected_no_return||q->expected_no_return==r.before_no_return)&&q->desired_no_return==r.observed_no_return;
  bool unchanged=base&&r.outcome==NoReturnOutcome::kUnchangedObserved&&r.mutation_started==false&&
    r.completion==NoReturnCompletion::kNotEntered&&r.before_no_return==r.observed_no_return&&same(*r.validated_context,*r.observed_context);
  bool changed=base&&r.outcome==NoReturnOutcome::kChangedFinalized&&r.mutation_started==true&&
    r.completion==NoReturnCompletion::kFinalizedShared&&r.before_no_return!=r.observed_no_return;
  return unchanged||changed?Status::Ok():Status::Error(error_codes::kParseError,"invalid originating annotation receipt; outcome uncertain");
}
inline StatusOr<NoReturnMutationReport> report(const ::libghidra::NoReturnMutationReport& p) {
  try {
    if(p.ByteSizeLong()>16384)throw std::invalid_argument("report exceeds profile bound");
    NoReturnMutationReport r;
    if(p.has_profile_id())r.profile_id=p.profile_id();
    if(p.has_validated_context())r.validated_context=context(p.validated_context());
    if(p.has_observed_context())r.observed_context=context(p.observed_context());
    if(p.has_subject())r.subject=subject(p.subject());
    if(p.has_effective_owner())r.effective_owner=subject(p.effective_owner());
    if(p.has_before_no_return())r.before_no_return=p.before_no_return();
    if(p.has_mutation_started())r.mutation_started=p.mutation_started();
    if(p.has_observed_no_return())r.observed_no_return=p.observed_no_return();
    if(p.has_observed_function_id())r.observed_function_id=p.observed_function_id();
    if(!::libghidra::NoReturnObservation_IsValid(p.observation()))throw std::invalid_argument("unknown observation");
    r.observation=static_cast<NoReturnObservation>(p.observation());
    if(!::libghidra::NoReturnPostcondition_IsValid(p.postcondition()))throw std::invalid_argument("unknown postcondition");
    r.postcondition=static_cast<NoReturnPostcondition>(p.postcondition());
    if(!::libghidra::NoReturnCompletion_IsValid(p.completion()))throw std::invalid_argument("unknown completion");
    r.completion=static_cast<NoReturnCompletion>(p.completion());
    if(!::libghidra::NoReturnOutcome_IsValid(p.outcome()))throw std::invalid_argument("unknown outcome");
    r.outcome=static_cast<NoReturnOutcome>(p.outcome());
    if(!::libghidra::FunctionAnnotationReason_IsValid(p.reason()))throw std::invalid_argument("unknown reason");
    r.reason=static_cast<FunctionAnnotationReason>(p.reason());
    if(!::libghidra::NoReturnCancellation_IsValid(p.cancellation()))throw std::invalid_argument("unknown cancellation");
    r.cancellation=static_cast<NoReturnCancellation>(p.cancellation());
    if(!::libghidra::FunctionAnnotationAnalysis_IsValid(p.analysis()))throw std::invalid_argument("unknown analysis");
    r.analysis=static_cast<FunctionAnnotationAnalysis>(p.analysis());
    if(r.profile_id&&*r.profile_id!=kFunctionNoReturnProfile)throw std::invalid_argument("unknown checked write profile");
    if(p.has_checks()) {
      const auto& c=p.checks();
      if(!::libghidra::FunctionFactsCoverage_IsValid(c.identity_profile())||!::libghidra::FunctionFactsCoverage_IsValid(c.dependency_admission())||
         !::libghidra::FunctionFactsCoverage_IsValid(c.prior_annotation())||!::libghidra::FunctionFactsCoverage_IsValid(c.postcondition()))throw std::invalid_argument("unknown check coverage");
      r.checks=NoReturnChecks{static_cast<FunctionFactsCoverage>(c.identity_profile()),static_cast<FunctionFactsCoverage>(c.dependency_admission()),
        static_cast<FunctionFactsCoverage>(c.prior_annotation()),static_cast<FunctionFactsCoverage>(c.postcondition())};
    }
    if((r.subject||r.effective_owner)&&!r.validated_context)throw std::invalid_argument("subject without validated context");
    if(r.observation==NoReturnObservation::kUnobserved) {
      if(r.observed_context||r.observed_no_return||r.observed_function_id)throw std::invalid_argument("unobserved target has facts");
    } else if(!r.observed_context||(r.observation==NoReturnObservation::kPresent)!=r.observed_function_id.has_value()||
              (r.observation==NoReturnObservation::kPresent)!=r.observed_no_return.has_value())throw std::invalid_argument("observation presence contradiction");
    if(r.validated_context&&r.observed_context&&r.validated_context->binding_id!=r.observed_context->binding_id)throw std::invalid_argument("cross-binding observations");
    if(r.mutation_started==true&&r.completion==NoReturnCompletion::kNotEntered)throw std::invalid_argument("mutation without own entry");
    if(r.cancellation==NoReturnCancellation::kHonoredBeforeDecision&&r.mutation_started!=false)throw std::invalid_argument("clean cancellation lacks known phase");
    if((r.outcome==NoReturnOutcome::kRejectedBeforeMutation||r.outcome==NoReturnOutcome::kCancelledBeforeDecision)&&r.mutation_started!=false)throw std::invalid_argument("clean rejection lacks known phase");
    if((r.outcome==NoReturnOutcome::kPartialOrUnknown||r.outcome==NoReturnOutcome::kUnconfirmed)&&r.mutation_started!=true)throw std::invalid_argument("uncertain outcome lacks mutation phase");
    if(r.outcome==NoReturnOutcome::kUnconfirmed&&r.completion!=NoReturnCompletion::kUnknown&&r.completion!=NoReturnCompletion::kPendingShared)throw std::invalid_argument("unconfirmed completion contradiction");
    if(r.outcome==NoReturnOutcome::kUnchangedObserved||r.outcome==NoReturnOutcome::kChangedFinalized) {
      auto status=valid(r);if(!status.ok())return StatusOr<NoReturnMutationReport>::FromError(std::move(status));
    }
    return StatusOr<NoReturnMutationReport>::FromValue(std::move(r));
  } catch(const std::exception& e) {return StatusOr<NoReturnMutationReport>::FromError(error_codes::kParseError,e.what());}
}
inline StatusOr<FunctionFactsReport> report(const ::libghidra::FunctionFactsReport& p) {
  try {
    if(p.ByteSizeLong()>16384)throw std::invalid_argument("report exceeds profile bound");
    FunctionFactsReport r;
    if(p.has_profile_id())r.profile_id=p.profile_id();
    if(p.has_validated_context())r.validated_context=context(p.validated_context());
    if(p.has_observed_context())r.observed_context=context(p.observed_context());
    if(p.has_subject())r.subject=subject(p.subject());
    if(p.has_effective_owner())r.effective_owner=subject(p.effective_owner());
    if(!::libghidra::FunctionAnnotationReason_IsValid(p.reason()))throw std::invalid_argument("unknown reason");
    r.reason=static_cast<FunctionAnnotationReason>(p.reason());
    if(r.profile_id&&*r.profile_id!=kFunctionFactsProfile)throw std::invalid_argument("unknown checked facts profile");
    if(p.groups_size()>4)throw std::invalid_argument("too many coverage groups");
    std::set<int> seen;
    for(const auto& g:p.groups()) {
      if(g.group()<1||g.group()>4||!seen.insert(g.group()).second||!::libghidra::FunctionFactsCoverage_IsValid(g.coverage()))throw std::invalid_argument("invalid group coverage");
      FunctionGroupFacts item;item.group=static_cast<FunctionFactsGroup>(g.group());item.coverage=static_cast<FunctionFactsCoverage>(g.coverage());
      if(g.has_annotations()) {FunctionAnnotationFacts a;if(g.annotations().has_no_return())a.no_return=g.annotations().no_return();item.annotations=a;}
      if(g.has_abi_scalars()) {
        const auto& a=g.abi_scalars();FunctionAbiScalars b;
        if(a.has_raw_stack_purge())b.raw_stack_purge=a.raw_stack_purge();
        if(a.has_native_is_valid())b.native_is_valid=a.native_is_valid();
        if(a.has_custom_variable_storage())b.custom_variable_storage=a.custom_variable_storage();
        if(a.has_var_args())b.var_args=a.var_args();
        if(a.has_calling_convention_name())b.calling_convention_name=a.calling_convention_name();
        if(a.has_signature_source())b.signature_source=a.signature_source();
        if(!::libghidra::FunctionPurgeState_IsValid(a.purge_state()))throw std::invalid_argument("unknown purge state");
        b.purge_state=static_cast<FunctionPurgeState>(a.purge_state());item.abi_scalars=b;
      }
      if(item.coverage==FunctionFactsCoverage::kComplete) {
        if(item.group==FunctionFactsGroup::kAnnotations) {
          if(!item.annotations||!item.annotations->no_return||item.abi_scalars)throw std::invalid_argument("incomplete annotation group");
        } else if(item.group==FunctionFactsGroup::kAbiScalars) {
          if(!item.abi_scalars||item.annotations)throw std::invalid_argument("incomplete ABI group");
          const auto& a=*item.abi_scalars;
          if(!a.raw_stack_purge||!a.native_is_valid||!a.custom_variable_storage||!a.var_args||!a.calling_convention_name||!a.signature_source||
             !text(*a.calling_convention_name,256)||!text(*a.signature_source,64)||
             *a.native_is_valid!=(*a.raw_stack_purge<=0xffffff)||
             a.purge_state!=(*a.native_is_valid?FunctionPurgeState::kKnown:*a.raw_stack_purge==0x7fffffff?FunctionPurgeState::kUnknown:FunctionPurgeState::kInvalid))
            throw std::invalid_argument("inconsistent native ABI scalars");
        } else throw std::invalid_argument("rich group outside profile");
      } else if(item.annotations||item.abi_scalars)throw std::invalid_argument("uncovered group has data");
      r.groups.push_back(std::move(item));
    }
    return StatusOr<FunctionFactsReport>::FromValue(std::move(r));
  } catch(const std::exception& e) {return StatusOr<FunctionFactsReport>::FromError(error_codes::kParseError,e.what());}
}
inline Status valid(const FunctionFactsReport& r,const GetFunctionFactsRequest& q) {
  bool valid=r.profile_id==q.profile_id&&r.reason==FunctionAnnotationReason::kUnknown&&r.validated_context&&r.observed_context&&
    same(q.expected_context,*r.validated_context)&&same(*r.validated_context,*r.observed_context)&&r.subject&&r.effective_owner&&
    same(*r.subject,*r.effective_owner)&&r.subject->symbol_id&&same(q.target,r.subject->entry)&&
    (!q.expected_symbol_id||q.expected_symbol_id==r.subject->symbol_id)&&r.groups.size()==4;
  for(const auto& g:r.groups) {
    bool requested=std::find(q.groups.begin(),q.groups.end(),g.group)!=q.groups.end();
    auto expected=!requested?FunctionFactsCoverage::kNotRequested:
      (g.group==FunctionFactsGroup::kAnnotations||g.group==FunctionFactsGroup::kAbiScalars)?FunctionFactsCoverage::kComplete:FunctionFactsCoverage::kUnavailableProfile;
    valid=valid&&g.coverage==expected;
    if(std::find(q.required_groups.begin(),q.required_groups.end(),g.group)!=q.required_groups.end())valid=valid&&g.coverage==FunctionFactsCoverage::kComplete;
  }
  return valid?Status::Ok():Status::Error(error_codes::kParseError,"invalid originating facts report");
}
} // namespace libghidra::client::annotation_wire
